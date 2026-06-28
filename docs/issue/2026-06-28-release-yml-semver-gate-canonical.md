---
title: release.yml semver gate を canonical pattern に合わせる (latest-release 並列 check 追加)
status: open
category: request
created: 2026-06-28T19:56:50+09:00
last_read:
open_entered: 2026-06-28T19:56:50+09:00
wip_entered:
blocked_entered:
pending_entered:
discarded_entered:
resolved_entered:
discard_reason:
pending_reason:
close_reason:
blocked_by:
origin: bump-semver dogfood
---

# release.yml semver gate を canonical pattern に合わせる (latest-release 並列 check 追加)

## 概要

release.yml の semver gate を bump-semver canonical pattern (DR-0039) に合わせて書き換える。`gh release view` 重複確認だけの現 gate では downgrade release を防げない。

## 背景

bump-semver canonical (DR-0039) で release.yml の semver gate pattern が更新された。kawaz/die の dogfood で発覚した「downgrade を release.yml が止められない」事故型 (= `gh release view` 単独 gate で SemVer 比較してない) と同型の hole が本リポにもある。

## 現状 (release.yml L18-32 該当)

`gh release view` の重複確認だけで semver compare gate 無し。version を後退させて push しても release が作成されてしまう。kawaz/die 実機事故 (v0.1.x 既存の上に後発 v0.0.2 が Latest 取った) と同型。

## 修正方針

bump-semver canonical の release.yml と DR-0039 を参照して、check-version step を以下 pattern に書き換え:

```yaml
FAIL=0
if LATEST_REL=$(bump-semver vcs get latest-release --repository "$REPO" 2>/dev/null); then
  if ! bump-semver compare gt "$CURRENT" "$LATEST_REL" -qq; then
    echo "::error::v${CURRENT} is not greater than latest GH release v${LATEST_REL}"; FAIL=1
  fi
fi
if LATEST_TAG=$(bump-semver vcs get latest-tag --include-prerelease --vcs git 2>/dev/null); then
  if ! bump-semver compare gt "$CURRENT" "$LATEST_TAG" -qq; then
    echo "::error::v${CURRENT} is not greater than latest git tag v${LATEST_TAG}"; FAIL=1
  fi
fi
[ "$FAIL" = "1" ] && exit 1
# 最終 guard: 同 version の重複 release 防止
gh release view "v${CURRENT}" --repo "$REPO" >/dev/null 2>&1 || echo "changed=true" >> "$GITHUB_OUTPUT"
```

## 参考

- bump-semver の `.github/workflows/release.yml` (canonical 実装)
- bump-semver の docs/decisions/DR-0039-release-yml-semver-gate-pattern.md (判断記録)
- kawaz/die dogfood 報告 (= 起票の発端): session 911732b3、2026-06-28

## 優先度

高 (= A 型 = downgrade 通る最弱の事故型)。bump-semver v0.43.0 release 後に `vcs get latest-release` が確実に install できるようになるので、それを待ってから着手で OK (= 今 v0.42.0 でも動くが、念のため canonical 後)。

## 受け入れ条件

- [ ] release.yml の check-version step が latest-release + latest-tag の並列 semver compare gate を持つ
- [ ] downgrade version で push しても release が作られない (手動確認 or CI テスト)
