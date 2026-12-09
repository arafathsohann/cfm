# cfm

A small multi-account Cloudflare CLI for Windows. One file, Python standard library only, no `pip install`.
Manage Workers, KV, R2, DNS and custom domains across several Cloudflare accounts, switching with `--account`.

## Requirements

- Windows 10/11
- Python 3.11+ on `PATH` (`python --version`)

## Install

```powershell
git clone https://github.com/arafathsohann/cfm.git
cd cfm
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Open a **new** terminal afterwards. Re-run `install.ps1` to update. No admin rights needed.
The installer copies `cfm.py` into a folder under `%LOCALAPPDATA%` and adds it to your user `PATH`.

## Quick start

```powershell
cfm accounts add myacct      # prompts for the API token (hidden) and account ID, verifies, saves
cfm whoami
cd path\to\worker            # folder with wrangler.toml
cfm deploy --dry-run
cfm deploy
```

Use `-a <alias>` on any command to override the default account:

```powershell
cfm -a other-acct workers list
cfm kv list -a other-acct
```

## Commands

| Command | What it does |
|---|---|
| `accounts add\|list\|use\|remove\|check` | Manage saved accounts |
| `whoami` | Verify the current account and token |
| `deploy [--dry-run] [--env X] [-c file]` | Deploy a Worker from `wrangler.toml` |
| `workers list\|delete` | List or delete Workers |
| `secret put\|list\|delete <worker> <key>` | Worker secrets (value read hidden) |
| `kv list\|create\|keys\|get\|put\|delete` | KV namespaces and values |
| `r2 list\|create\|delete` | R2 buckets |
| `dns zones\|list\|add\|delete` | Zones and DNS records |
| `domain <hostname> <worker>` | Attach a custom domain to a Worker |
| `self-uninstall` | Remove cfm, saved accounts and the `PATH` entry |

`deploy` reads `name`, `main`, `compatibility_date`, `compatibility_flags`, `[vars]`, `kv_namespaces`,
`r2_buckets`, `d1_databases`, `services` and `[triggers] crons`. Existing Worker secrets are kept on redeploy.
`dns add` refuses to overwrite an existing record that points somewhere else.

## How tokens are stored

- Saved accounts live in a randomly named folder under `%APPDATA%`, in a file with a neutral name.
- The file is encrypted with Windows DPAPI (bound to your Windows user, with an app-specific key).
  It cannot be decrypted on another PC or user account.
- Tokens are never printed, and error output is scrubbed of known tokens.
- This does not stop malware that runs as your Windows user. Use scoped API tokens with an expiry
  and IP filtering, and revoke a token quickly if you suspect exposure.

## Limitations

- Single-file ES module Workers only (no multi-file bundling).
- Static assets (`./public`) are not uploaded.
- No R2 multipart upload; D1 and other bindings beyond those listed are not handled.
- Windows only (DPAPI).

## License

MIT
