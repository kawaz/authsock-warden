# authsock-warden Design

## 概要
SSH_AUTH_SOCK の番人。複数の鍵ソース（1Password SSH agent、op CLI、ファイル）を統合し、鍵フィルタリング + 署名条件制御 + 鍵の遅延取得/自動破棄を行うSSH agentプロキシ。

## 名前の由来
authsock（SSH_AUTH_SOCK）+ warden（番人・管理人）

## 解決する問題
- SSH署名に1PasswordのSSH agent（SSH_AUTH_SOCK）を使っている
- 1Password側では鍵ごとに再認証（TouchID）のタイムアウトを個別設定できない
- 秘密鍵のローカルコピーは作りたくない（セキュリティ・2重管理の観点）
- AI agentがリモートからSSH署名を行う際、TouchIDが物理的に不可能
- 用途ごとに異なるソケットで異なる鍵セット・ポリシーを適用したい

## アーキテクチャ

### レイヤー構成
1. **SSH Agent Protocol サーバ** — Unix domain socket で SSH agent protocol を提供
2. **KeySource 抽象化** — 複数の鍵ソースを統一インタフェースで管理
3. **フィルタレイヤー** — ソケット単位で公開鍵の可視性を制御（authsock-filter由来）
4. **ポリシーエンジン** — 鍵ごと・ソケットごとの署名許可条件（3層ポリシー）
5. **鍵ライフサイクル管理** — 4状態遷移、タイムアウト、re-auth
6. **セキュリティ** — メモリ保護（hardened runtime での署名、mlock, zeroize）

### source グループ

authsock-warden は「source」を鍵の出どころのグループとして扱う。1つの source が複数の member（鍵ソース）を束ねる。

#### member の種類

| member 記法 | 署名方式 | 鍵の在処 | 認証 |
|---|---|---|---|
| `op://[VAULT[/ITEM]]` | warden がローカル署名 | op CLI で遅延取得 → メモリ | TouchID |
| `agent:PATH` or socket パス | upstream に転送 | upstream が保持 | upstream 任せ |
| `file:PATH` or 通常ファイルパス | warden がローカル署名 | ファイルから読み込み → メモリ | パスフレーズ |

`op://` 記法は 1Password 公式の secret reference 形式と一致。`op://` で全鍵、`op://vault` で vault 限定、`op://vault/item` で特定鍵。

プレフィックスなしのパスはファイル種別で自動判定（socket → agent、通常ファイル → file）。

#### source とソケットの関係

```
source "work" (members: op://Private, agent:/path/to/1password.sock, file:~/.ssh/id_work)
  └── socket /tmp/work.sock (filters: comment=~@work)
  └── socket /tmp/all.sock (no filters)

source "personal" (members: ~/.ssh/id_personal)
  └── socket /tmp/personal.sock
```

ソケットは1つの source グループを参照する（`source = "work"`）。複数種類の鍵を使いたければ source の members にまとめる。

#### CLI 対応

```bash
# --source がグループを開始、以降の --socket はそのグループに属する
authsock-warden run \
  --source op://Private,~/Library/.../agent.sock \
  --socket /tmp/work.sock comment=*@work* \
  --socket /tmp/all.sock

# 名前付き
authsock-warden run \
  --source work=op://,~/Library/.../agent.sock \
  --socket /tmp/work.sock

# --source 省略時は $SSH_AUTH_SOCK を暗黙の agent ソースとして使用
authsock-warden run --socket /tmp/warden.sock
```

#### 同一公開鍵の優先順位

members の順序で先勝ち。`["op://", "agent:..."]` なら op が優先。

### 鍵の4状態ライフサイクル

```
Not Loaded → Active → Locked → Forgotten
                ↑        │
                └────────┘ (re-auth)
```

| 状態 | メモリ | 署名 | 遷移条件 |
|---|---|---|---|
| Not Loaded | なし | 不可 | → Active: 初回取得（TouchID/パスフレーズ） |
| Active | あり | 可 | → Locked: timeout (on_timeout = "lock") |
| Locked | あり | 不可（re-auth待ち） | → Active: re-auth 成功 |
| Forgotten | ゼロクリア済み | 不可 | → Active: 再取得（TouchID必須） |

agent (proxy) ソースはメモリに鍵を持たないので lock/forget 対象外。署名の可否は upstream agent に委ねる。

### 署名フロー
1. クライアントがSSH_AUTH_SOCKに署名リクエスト送信
2. 接続元プロセス判定（LOCAL_PEERPID + プロセスツリー遡上）
3. ポリシーエンジンが許可判定（effective ポリシー = key ∩ socket）
4. KeySource に署名を委譲:
   - agent: upstream に転送
   - op/file: 鍵ストアから秘密鍵取得（未ロードなら取得 → 認証）→ warden自身が署名
5. レスポンス返却
6. タイムアウト/アイドル条件で鍵を Locked または Forgotten に遷移

### refresh フロー

refresh は常に同一フローで、ローカル/リモートを区別しない。warden 独自の認証が必須であり、op item get の成功は認証としてカウントしない:

```
refresh:
  1. warden 独自の認証（必須）
     設定された認証方式で認証:
     - re-auth command: 外部スクリプト（TouchIDラッパー、Passkey等）
     → 認証成功: ステップ2へ
     → 認証失敗: エラー
  2. 認証成功後の処理
     - op item get を試みる（ベストエフォート、鍵更新可能なら更新）
     - タイマーリセット
```

re-auth command で外部委譲することで、ユーザーが自分の環境に最適な認証フローを自由に構築可能。ローカル/リモートの判定は command 側の責任で、warden は結果（exit code）だけを見る。

### 公開鍵 → itemid マッピング（起動時）
1. 1Password SSH agentに公開鍵一覧を要求（ssh-add -L相当）
2. op item list --categories "SSH Key" でitemid一覧 + fingerprint取得（TouchID 1回）
3. fingerprint でマッチング → {pubkey_wire_format → itemid} マップ構築

## ポリシーの3層構造

1. **[[keys]]** — 鍵ごとのグローバルポリシー（天井）
2. **[sockets.xxx]** — ソケットごとのポリシー（制限のみ可、天井を超えられない）
3. **effective** = key と socket の交差（most restrictive wins）

ルール:
- `timeout`: min(key.timeout, socket.timeout)
- `allowed_processes`: key.processes ∩ socket.processes
- 未指定 = 制限しない（天井側に従う）

セキュリティツールとして、ソケット設定で意図せず天井を超えて緩くなることを防ぐ。

## re-auth 設計

on_timeout = "lock" の場合、メモリに鍵を保持したまま署名をロック。re-auth で解除。
on_timeout = "forget" の場合、即座にゼロクリア。再取得にはTouchID必須。

### 認証手段

初期実装は **re-auth command**（外部スクリプトに委譲）のみ。他は将来のビルトインオプション。

| 手段 | ローカル | リモート | 状態 |
|---|---|---|---|
| **command** | OK | OK | 初期実装 |
| macOS LocalAuthentication | OK | 不可 | 将来オプション |
| localhost HTTP + WebAuthn | OK | 不可 | 将来オプション |
| relay + WebAuthn | 不可 | OK | 将来オプション |

```toml
[auth]
method = "command"
command = "/path/to/notify-and-verify.sh"
# exit 0 = approved, exit 1 = denied
```

command でユーザーが自由に認証フローを組める（TouchID ラッパー、Passkey、Push通知等）。

### セキュリティ設計

macOS で同じ uid の他プロセスからメモリの読み書き・デバッガの接続・ライブラリの差し込みを断る境界は、配布バイナリの署名だけ。release ワークフローで Developer ID と `codesign --options runtime` (hardened runtime) で署名し、保護を緩める entitlement (`com.apple.security.get-task-allow`、`cs.allow-dyld-environment-variables`、`cs.disable-library-validation`、`cs.disable-executable-page-protection`) を付けない。カーネル (AMFI) が task port の取得、ptrace の接続、起動時の `DYLD_INSERT_LIBRARIES` を断る。ソースからのビルドはこの署名を持たないので、この境界も持たない。根拠は reference の `macos-process-protection` の M1、M2。

プロセスの中で行う次の手法は、境界が崩れた時の被害を減らすか、別の経路を塞ぐもので、境界にはならない。

| レイヤー | 手法 | 効果 | 効かないもの |
|---|---|---|---|
| L0 | DYLD_INSERT_LIBRARIES の検出 (警告を出すだけ) | 差し込みの痕跡をログに残す | 差し込まれたライブラリの constructor は `main` より前に動くので、検出の前に秘密に触れる |
| L1 | ptrace(PT_DENY_ATTACH) | ptrace での接続と `lldb` を断る | task port からのメモリの読み書きは止めない |
| L2 | mlock() | スワップ禁止 | 動作中のメモリの読み取り |
| L3 | zeroize クレート | Drop時自動ゼロクリア | 使っている間の値 |
| L4 | `setrlimit(RLIMIT_CORE)` を 0 | コアダンプのファイルに写るのを防ぐ | `get-task-allow` の無いプロセスのコアダンプは上限に依らずカーネルが断るので、macOS では重ねの守り |

### プロセス判定
- macOS: LOCAL_PEERPID でクライアントPID取得 → proc_pidpath/sysctl で親方向に遡上
- Linux: SO_PEERCRED でPID取得 → /proc/{pid}/exe, /proc/{pid}/status で遡上
- allowed_processes リストとプロセスチェーン全体をマッチング

## 設定ファイル

```toml
[policy]
idle_check_interval = "30s"
idle_check_command = "/path/to/cmux-check.sh"

[auth]
method = "command"
command = "/path/to/notify-and-verify.sh"

# source グループ定義
[[sources]]
name = "work"
members = [
    "op://Private",
    "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock",
]

[[sources]]
name = "personal"
members = ["~/.ssh/id_personal"]

# ソケット定義
[sockets.work]
path = "$XDG_RUNTIME_DIR/authsock-warden/work.sock"
source = "work"
filters = ["comment=~@work"]
timeout = "1h"
allowed_processes = ["git"]

[sockets.all]
path = "$XDG_RUNTIME_DIR/authsock-warden/all.sock"
source = "work"

# 鍵ごとのポリシー
[[keys]]
public_key = "ssh-ed25519 AAAA..."
timeout = "4h"
on_timeout = "lock"
forget_after = "24h"
allowed_processes = ["ssh", "git", "jj"]
```

## op 鍵発見戦略（DR-011）

### 初回リクエスト時
1. ディスクキャッシュ読み込み（`~/.cache/authsock-warden/op_map.json`）
2. `op item list --categories SSH_KEY` → fingerprint-to-itemid マップ（TouchID 1回）
3. キャッシュヒット → 即座に公開鍵解決
4. 1Password agent socket → REQUEST_IDENTITIES → fingerprint 照合
5. 残り → `op item get` 並列実行
6. キャッシュ更新保存

### 2回目以降の REQUEST_IDENTITIES
1. 1Password agent socket に問い合わせ（即座、TouchID なし）
2. 新しい鍵を検出 → キャッシュとマッチングして追加
3. `op item list` は再実行しない

### 署名時
- 秘密鍵はメモリにキャッシュ（初回のみ `op item get --reveal`）
- 2回目以降の署名は即座

## 技術スタック
- 言語: Rust (edition 2024)
- 非同期: tokio
- SSH鍵: ssh-key クレート
- CLI: clap (derive)
- 設定: serde + toml
- セキュリティ: zeroize, libc (mlock/ptrace)

## authsock-filter との関係
authsock-warden は kawaz/authsock-filter の後継プロジェクト。authsock-filter の protocol/agent/filter モジュールを移植し、署名デーモン・メモリ保護・プロセス判定機能を追加。authsock-filter は既存ユーザー向けにそのまま維持。agent (proxy) ソースタイプにより authsock-filter の機能を完全に包含する。
