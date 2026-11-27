---
title: 接続元のプロセスを pid とプロセス名でなく audit token とコード署名で識別するか決める
status: open
category: task
created: 2026-11-27
origin: 自リポ (暗号・プロセス保護の文書の見直し)
---

# 接続元のプロセスを pid とプロセス名でなく audit token とコード署名で識別するか決める

## 概要

macOS の接続元の判定は、`LOCAL_PEERPID` で pid を取り、`proc_pidpath` と `sysctl` で親を辿って、`allowed_processes` のプロセス名 (例: `git`、`ssh`) と照らしている (`docs/design.md` の「プロセス判定」、`src/policy/process.rs`)。この方式には次の 2 つの弱さがある。

- pid は、相手が終わると再利用されて無関係のプロセスを指す。`LOCAL_PEERPID` は読んだ時点の値で、判定の間に別のプロセスに入れ替わりうる
- プロセス名と実行パスは、同じ uid の任意のプロセスが名乗れる (同じ名前のバイナリを置いて起動すれば一致する)

署名を許すかを決める判定なので、相手のコードの身元を audit token で引き、コード署名で照らす形 (`LOCAL_PEERTOKEN` → `SecCodeCopyGuestWithAttributes` に `kSecGuestAttributeAudit` → `SecCodeCheckValidity` に requirement) に変えるかを決める。親を辿る部分も、pid で辿る限り同じ取り違えが起きうる。

## 背景

- reference の `macos-process-protection` の M5 は、入口が秘密を使う操作を代行するなら、相手のコードの身元を pid でなく audit token で引くことを求めている
- 後継の cache-warden でも同じ論点を扱っている。こちらで直すか、cache-warden に寄せて閉じるかも含めて決める

## 受け入れ条件

- [ ] 接続元の識別を audit token とコード署名に変えるか、変えない理由を DR に残すかを決める
- [ ] 変える場合、`allowed_processes` の書式 (名前か requirement か) を決め、`docs/design.md` と README の「Process-aware access control」を合わせる

## 解決時の記録先

- 設計判断を伴う: `docs/decisions/DR-NNN-...md`
