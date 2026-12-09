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
| `deploy [--dry-run] [--env X] [-c file] [--no-assets]` | Deploy a Worker from `wrangler.toml` (multi-file modules, static assets, Firebase service account) |
| `workers list\|delete` | List or delete Workers |
| `secret put\|list\|delete <worker> <key>` | Worker secrets (value read hidden) |
| `kv list\|create\|keys\|get\|put\|delete` | KV namespaces and values |
| `r2 list\|create\|delete\|upload\|abort` | R2 buckets; `upload` is a resumable multipart upload (run `accounts r2 <alias>` once to save R2 S3 keys) |
| `dns zones\|list\|add\|delete\|purge` | Zones, DNS records and cache purge (`add --update` changes an existing record) |
| `domain <hostname> <worker>` | Attach a custom domain to a Worker |
| `self-uninstall` | Remove cfm, saved accounts and the `PATH` entry |

`deploy` reads `name`, `main`, `compatibility_date`, `compatibility_flags`, `[vars]`, `kv_namespaces`,
`r2_buckets`, `d1_databases`, `services`, `[assets]` and `[triggers] crons`. Relative JS imports are followed and
uploaded as modules. A `*firebase-adminsdk*.json` next to `wrangler.toml` is injected as `FIREBASE_*` bindings.
Existing Worker secrets are kept on redeploy, and `--dry-run` redacts secrets and password-like vars.
`dns add` refuses to overwrite an existing record that points somewhere else.

## How tokens are stored

- Saved accounts live in a randomly named folder under `%APPDATA%`, in a file with a neutral name.
- The file is encrypted with Windows DPAPI (bound to your Windows user, with an app-specific key).
  It cannot be decrypted on another PC or user account.
- Tokens are never printed, and error output is scrubbed of known tokens.
- This does not stop malware that runs as your Windows user. Use scoped API tokens with an expiry
  and IP filtering, and revoke a token quickly if you suspect exposure.

## Limitations

- ES modules only: relative JS imports are followed, but npm packages and non-JS imports are not bundled.
- Bindings other than vars, KV, R2, D1, services, assets and Firebase are not handled.
- Windows only (DPAPI).

## License

MIT
