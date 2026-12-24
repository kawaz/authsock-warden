---
title: TMPDIR のパスが長いと、Unix socket を作るテスト 5 件が落ちる
status: open
category: bug
created: 2026-12-24
origin: kawaz/bump-semver のセッションから
---

# TMPDIR のパスが長いと、Unix socket を作るテスト 5 件が落ちる

Claude Code のセッションでは `TMPDIR` が `<リポ>/tmp.local/<セッション id>/` を向く。長さが 113 文字の `TMPDIR` で `just push` を走らせると、テストが一時ディレクトリの下に作る socket のパスが `sun_path` の上限を超え、`path must be shorter than SUN_LEN` で次の 5 件が落ちる (2026-12-24、macOS)。

- `agent::server::tests::test_server_bind_and_cleanup`
- `agent::server::tests::test_server_removes_stale_socket`
- `policy::process::tests::test_get_peer_pid_from_unix_socket`
- `utils::socket::tests::test_remove_existing_socket_in_use`
- `utils::socket::tests::test_remove_existing_socket_stale`

`TMPDIR="$(getconf DARWIN_USER_TEMP_DIR)" just push` のように短い一時ディレクトリを指定すれば避けられる。長いパスのまま扱う方法は claude-rules-personal の reference `unix-socket-path` にある。
