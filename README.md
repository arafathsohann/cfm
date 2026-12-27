# cfm

A multi-account Cloudflare CLI for Windows. One file, Python standard library only, no `pip install`.
Manage Workers, Pages, KV, R2, D1, DNS and custom domains across several Cloudflare accounts.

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
It works in cmd, PowerShell and **Git Bash** (an extensionless `cfm` launcher is installed alongside `cfm.cmd`;
in Git Bash it runs through `winpty` when available so the hidden token prompt works).
Without a console (scripts, CI): `cfm accounts add <alias> --account-id <id> --token-stdin < token.txt`.

## Claude Code skill

`skill/cfm/SKILL.md` teaches Claude Code how to use cfm. After installing the CLI, copy it into your skills folder:

```powershell
New-Item -ItemType Directory -Force "$HOME\.claude\skills\cfm" | Out-Null
Copy-Item .\skill\cfm\SKILL.md "$HOME\.claude\skills\cfm\"
```

## Quick start

```powershell
cfm accounts add myacct      # prompts for the API token (hidden) and account ID, verifies, saves
cfm whoami
cd path\to\worker            # folder with wrangler.toml
cfm deploy --dry-run
cfm deploy
```

Pick an account with `-a <alias>` (before or after the command) or the `CFM_ACCOUNT` environment variable.
`cfm deploy` also picks the saved account whose ID matches `account_id` in `wrangler.toml`, and **refuses** to
deploy if the account you chose does not match it (`--force-account` overrides). This stops a copied worker
folder from silently landing in the wrong account.

## Create a token from a Global API Key

```powershell
cfm accounts mint myacct                          # asks for the login email and the key (hidden)
cfm accounts mint myacct --key-file key.txt       # line 1: email, line 2: Global API Key
cfm accounts mint myacct --expires-days 90 --dry-run
```

This creates a token with every account, zone and user permission Cloudflare offers, limited to one account,
then verifies and saves it. The Global API Key is never saved and the token is never printed. If verification or
saving fails, the new token is deleted again. Pass `--account-id` if the login has several accounts.
A full-access token can do nearly anything in the account, including creating more tokens. Prefer a scoped token
with `accounts add` when you need less. Delete the key file when you are done with it.

## Commands

| Command | What it does |
|---|---|
| `accounts add\|list\|use\|remove\|check\|r2` | Manage saved accounts (`r2` saves S3 keys, only needed for multipart upload) |
| `accounts mint <alias>` | Create a full-access API token from a Global API Key and save it |
| `whoami` | Verify the current account and token |
| `deploy [--dry-run] [--env X] [-c file] [--no-assets] [--force-account]` | Deploy a Worker from `wrangler.toml` |
| `workers list\|info\|deployments\|rollback\|delete` | Inspect, roll back or delete Workers |
| `tail <worker> [--json] [--seconds N]` | Stream live logs |
| `secret put\|bulk\|list\|delete` | Worker secrets (`put --stdin` for scripts, `bulk` from `.json` / `KEY=VALUE`) |
| `kv list\|create\|delete-ns\|keys\|get\|put\|delete\|bulk-put\|bulk-delete` | KV namespaces and values (paginated, `put --ttl`, `put --stdin`) |
| `d1 list\|create\|info\|delete\|query` | D1 databases and SQL |
| `r2 list\|create [--public]\|public\|delete` | R2 buckets and the `r2.dev` public URL |
| `r2 ls\|get\|put\|rm` | R2 objects with your normal token (`put` takes a file or a directory) |
| `r2 upload\|abort` | Resumable multipart upload for big files |
| `dns zones\|add-zone\|list\|add\|delete\|purge` | Zones, DNS records and cache purge (`add --update` changes an existing record) |
| `domain <hostname> <worker>` / `domains list\|remove` | Worker custom domains |
| `routes list\|add\|delete <zone>` | Worker routes |
| `redirects list\|media-set\|host-set` | Zone-level Redirect Rules: media paths, or one hostname to another (`--dry-run` previews) |
| `pages list\|info\|create\|delete\|deployments\|rollback` | Cloudflare Pages projects |
| `pages deploy <dir> --project <name>` | Direct Upload of static files (`--create`, `--branch`, `--dry-run`); Pages Functions are not supported |
| `pages domains\|domain-add\|domain-remove` | Pages custom domains (`domain-add` creates the DNS record) |
| `self-uninstall` | Remove cfm, saved accounts and the `PATH` entry |

Destructive commands ask you to type the name to confirm; add `-y` to skip the prompt in scripts.

`deploy` reads `name`, `main`, `compatibility_date`, `compatibility_flags`, `[vars]`, `kv_namespaces`,
`r2_buckets`, `d1_databases`, `services`, `ai`, `queues.producers`, `analytics_engine_datasets`, `hyperdrive`,
`vectorize`, `[assets]`, `[triggers] crons`, `routes`, `workers_dev`, `limits`, `placement`, `observability` and
`[env.X]` (the worker is named `name-X`, like wrangler). Relative imports are followed and uploaded as modules
(`.js`, `.mjs`, `.json`, `.wasm`, `.txt`). A `*firebase-adminsdk*.json` next to `wrangler.toml` is injected as
`FIREBASE_*` bindings. Existing Worker secrets are kept on redeploy, and `--dry-run` redacts secrets and
password-like vars.

## How tokens are stored

- Saved accounts live in a randomly named folder under `%APPDATA%`, in a file with a neutral name.
- The file is encrypted with Windows DPAPI (bound to your Windows user, with an app-specific key).
  It cannot be decrypted on another PC or user account. The previous version is kept as `d.bak`.
- Tokens are never printed, and error output is scrubbed of known tokens.
- This does not stop malware that runs as your Windows user. Use scoped API tokens with an expiry
  and IP filtering, and revoke a token quickly if you suspect exposure.

## Compared with wrangler

cfm covers day-to-day Workers operations with many named accounts instead of one login. It does not replace
`wrangler dev` (local runtime), npm bundling, Durable Object migrations, Pages Functions, Queues consumers, Vectorize,
Workflows or Containers; use `npx wrangler` for those.

## Development

```powershell
python -m unittest discover -s tests -v
```

## License

MIT
