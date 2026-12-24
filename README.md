# authsock-warden

SSH agent proxy with key filtering, process-aware access control, and 1Password integration.

The "warden" (guardian) of your `SSH_AUTH_SOCK` -- controls which keys are visible, which processes can sign, and when keys should be forgotten.

## Features

- **Multiple key sources** -- Aggregate keys from 1Password (`op://`), SSH agent sockets, and local files through a single socket
- **1Password local signing** -- Fetch keys via `op` CLI, sign locally with warden-managed timeouts (independent of 1Password's app-wide timeout)
- **Per-socket key filtering** -- comment, fingerprint, key type, public key, keyfile, GitHub user filters with AND/OR logic
- **Process-aware access control** -- Restrict key usage by connecting process identity (PID + process tree walking)
- **Per-key timeouts** -- Independent timeout and forget-after settings per key
- **4-state key lifecycle** -- Not Loaded -> Active -> Locked -> Forgotten
- **Remote re-auth** -- Unlock locked keys via external command (Passkey, push notification) without TouchID
- **Memory protection** -- Private keys zeroized on drop and mlocked. On macOS, what keeps other processes of the same user from reading the process memory, attaching a debugger or injecting libraries is the release signing: Hardened Runtime (`codesign --options runtime`) with none of the entitlements that relax it (`get-task-allow` etc.). `ptrace(PT_DENY_ATTACH)`, the `DYLD_INSERT_LIBRARIES` warning and the zero core dump limit are extra layers, not boundaries: `PT_DENY_ATTACH` stops ptrace and lldb but not reads through the task port, and an injected library runs before the warning is checked. Builds from source are not signed this way and do not get this protection
- **Smart key discovery** -- Disk cache + 1Password agent fast path + op CLI fallback (typically ~5s first run, instant thereafter)
- **OS service** -- Register as launchd (macOS) or systemd (Linux) service

## Architecture

```
                          +----------------------+
SSH clients --> socket A -|                      |-> 1Password SSH agent
SSH clients --> socket B -|  authsock-warden     |-> op CLI (1Password)
SSH clients --> socket C -|                      |-> Local key files
                          +----------------------+
                           Filters + Process check
                           + Key lifecycle + Timeout
```

## Installation

```bash
# Homebrew (macOS / Linux)
brew install kawaz/tap/authsock-warden
# macOS: Cask (.app bundle) が自動選択される
# Linux: Formula (bare binary) が自動選択される

# From source
cargo install --path .
```

### Verifying where an archive was built

Archives from releases after v0.1.29 carry an [artifact attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations) that records which commit this repository's release workflow built them from. You can verify it with the [GitHub CLI](https://cli.github.com/):

```bash
# A downloaded archive
gh attestation verify authsock-warden-x86_64-unknown-linux-gnu.tar.gz --repo kawaz/authsock-warden

# The archive Homebrew installs from (macOS)
brew fetch --cask kawaz/tap/authsock-warden
gh attestation verify "$(brew --cache --cask kawaz/tap/authsock-warden)" --repo kawaz/authsock-warden
```

The command exits 0 when verification succeeds, and non-zero for a modified file or a file without an attestation. The attestation covers the archive itself, so verify it before extracting; the extracted app or binary cannot be verified on its own. It proves only where the archive was built, not that the code is safe.

## Quick Start

```bash
# Simplest: proxy $SSH_AUTH_SOCK with no filtering
authsock-warden run --socket /tmp/authsock-warden.sock

# Use 1Password local signing (warden manages key timeouts)
authsock-warden run --source op:// --socket /tmp/authsock-warden.sock

# With filters
authsock-warden run \
  --source op://Private \
  --socket /tmp/work.sock comment=*@work* type=ed25519

# Use the proxy
export SSH_AUTH_SOCK=/tmp/authsock-warden.sock
ssh-add -L
```

## Configuration

Create `~/.config/authsock-warden/config.toml`:

```toml
# 1Password account (required if multiple accounts configured)
# op_account = "kawaz.1password.com"

# Source groups bundle multiple key sources under one name
[[sources]]
name = "work"
members = [
    "op://Private",           # 1Password vault (warden signs locally)
    "agent:~/.ssh/agent.sock", # SSH agent proxy (upstream signs)
]

# Socket definitions
[sockets.work]
path = "$XDG_RUNTIME_DIR/authsock-warden/work.sock"
source = "work"
filters = ["comment=~@work", "type=ed25519"]
allowed_processes = ["git", "ssh", "jj"]

[sockets.all]
path = "/tmp/authsock-warden.sock"
source = "work"

# Per-key policies (optional)
[[keys]]
public_key = "ssh-ed25519 AAAA..."
timeout = "4h"
on_timeout = "lock"       # Keep in memory but require re-auth
forget_after = "24h"      # Zeroize after 24h regardless
allowed_processes = ["ssh", "git", "jj"]
```

### Source Member Types

| Member | Mode | Description |
|---|---|---|
| `op://` | Local signing | All 1Password SSH keys |
| `op://vault` | Local signing | Keys in a specific vault |
| `op://vault/item` | Local signing | A specific key |
| `agent:PATH` | Proxy | Forward to SSH agent socket |
| `file:PATH` | Local signing | Load private key from file |
| `PATH` | Auto-detect | Socket -> agent, file -> key |

### Filter Types

| Filter | Example | Description |
|---|---|---|
| `comment=` | `comment=*@work*` | Glob, `~regex`, or exact match |
| `fingerprint=` | `fingerprint=SHA256:xxx` | SHA256 or MD5 fingerprint |
| `type=` | `type=ed25519` | Key type (ed25519, rsa, ecdsa, dsa) |
| `github=` | `github=kawaz` | Keys from github.com/user.keys |
| `pubkey=` | `pubkey=ssh-ed25519 AAAA...` | Full public key match |
| `keyfile=` | `keyfile=~/.ssh/allowed` | Keys from authorized_keys file |
| `not-*` | `not-type=dsa` | Negate any filter |

See `examples/` for more configuration examples.

## Service Management

```bash
# Register as OS service (launchd on macOS, systemd on Linux)
authsock-warden service register

# Check status
authsock-warden service status

# View logs
authsock-warden log --since 5m
authsock-warden log --follow

# Unregister
authsock-warden service unregister
```

### macOS: Full Disk Access (FDA)

`op://` ソースを使用する場合、macOS では Full Disk Access の付与が必要です。`service register` 時に未設定であれば自動的に案内が表示され、System Settings の該当ページが開きます。AuthsockWarden.app を ON にするだけで設定完了です。

FDA なしでも動作しますが、サービス起動時やアップグレード後に TCC ダイアログが毎回表示されます。

## Configuration Management

```bash
# Show config file contents
authsock-warden config show

# Open in editor
authsock-warden config edit

# Print config file path
authsock-warden config path
```

## Comparison with 1Password SSH Agent

authsock-warden complements (not replaces) 1Password's SSH agent:

| Feature | 1Password | authsock-warden |
|---|---|---|
| Per-key timeout | App-wide only | Per-key configurable |
| Remote re-auth | TouchID only | External command (Passkey, etc.) |
| Multiple sources | Own keys only | 1Password + files + other agents |
| Per-socket filtering | Single socket | Multiple sockets with filters |
| Process restriction | GUI approval | Automatic process tree matching |
| Local signing | N/A | Warden fetches key, signs locally |

## Shell Completion

```bash
# Bash
source <(authsock-warden completion bash)

# Zsh
source <(authsock-warden completion zsh)

# Fish
authsock-warden completion fish | source
```

## Environment Variables

| Variable | Description |
|---|---|
| `SSH_AUTH_SOCK` | Default upstream agent (when no `--source`) |
| `AUTHSOCK_WARDEN_CONFIG` | Config file path override |
| `XDG_CONFIG_HOME` | Config directory (default: `~/.config`) |
| `XDG_RUNTIME_DIR` | Runtime directory for sockets |
| `XDG_CACHE_HOME` | Cache directory (default: `~/.cache`) |

## License

MIT License -- Yoshiaki Kawazu (@kawaz)
