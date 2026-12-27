---
name: cfm
description: Use the global `cfm` CLI for ANY Cloudflare task on this machine - deploying or inspecting Workers, wrangler.toml deploys, KV, R2 buckets/objects, D1, DNS records, cache purge, custom domains, routes, worker secrets, live logs (tail), rollbacks, and switching between several Cloudflare accounts. Trigger on "deploy the worker", "cloudflare", "workers.dev", "wrangler", "KV", "R2", "D1", "DNS record", "purge cache", "custom domain", "worker secret", "tail logs", "rollback", "which cloudflare account", or when about to run wrangler.
---

# cfm - multi-account Cloudflare CLI

`cfm` is installed globally (cmd, PowerShell and Git Bash). Source: https://github.com/arafathsohann/cfm. Run `cfm --help` or `cfm <command> --help` for exact flags.

## Rules (read first)
- Use `cfm` for all Cloudflare work. Do NOT use `wrangler login`, `npx wrangler deploy` or raw API calls.
- NEVER read, print, copy or search for API tokens (`.cf-token`, `creds*.txt`, env vars). Tokens live DPAPI-encrypted in cfm's own store; you never need them.
- If `cfm whoami` shows no account or an invalid token, ask the USER to run `cfm accounts add <alias>` (hidden prompt) - you cannot do it for them.
- If `cfm` is "not found", the terminal predates the install: open a new one.
- Look before you change: `cfm accounts list`, `cfm whoami`, `cfm workers list`, `cfm deploy --dry-run`. Only deploy/delete/overwrite when the task asks for it. Destructive commands prompt for confirmation; do not add `-y` unless the user asked for unattended runs.
- `cfm tail` output can contain device ids and login query strings: never paste it into docs, commits or chat.

## Accounts
```
cfm accounts list              # * = default
cfm accounts use <alias>       # change default
cfm -a <alias> <command>       # one-off account (also $CFM_ACCOUNT)
cfm accounts check             # verify every saved token
```
`cfm deploy` picks the saved account whose ID equals `account_id` in `wrangler.toml`, and REFUSES if the chosen account differs (`--force-account` overrides - ask the user first).

## Deploy a Worker
```
cfm deploy --dry-run -c path/to/wrangler.toml     # secrets and password-like vars are redacted
cfm deploy -c path/to/wrangler.toml               # prints https://<name>.<subdomain>.workers.dev
cfm deploy --env staging                          # worker named <name>-staging
```
Handles ES modules (relative imports followed), `[vars]`, KV, R2, D1, services, AI/queue/analytics/hyperdrive/vectorize bindings, `[assets]` static files, crons, `routes`, `workers_dev`, limits/placement/observability, and a `*firebase-adminsdk*.json` next to the toml. Existing Worker secrets survive a redeploy. Not supported: npm bundling, Durable Object migrations, `wrangler dev` (use `npx wrangler dev` for those).

## Cloudflare Pages
```
cfm pages list | info <p> | deployments <p> | create <p> | rollback <p> [--id X] | delete <p>
cfm pages deploy <dir> --project <p> [--branch b] [-m msg] [--create] [--dry-run]
cfm pages domains <p> | domain-add <p> <host> | domain-remove <p> <host>
cfm redirects host-set <zone> <from-host> <to-host> [--dry-run]     # e.g. www -> root
```
Direct Upload of static files, including `_headers` and `_redirects`. Without `--branch` the deploy goes to PRODUCTION. Pages Functions (`_worker.js`, `functions/`) are not supported. `cfm deploy` publishes a Worker, never a Pages project: check `cfm pages list` before deploying a static site.

## Everyday commands
```
cfm workers list | info <w> | deployments <w> | rollback <w> | delete <w>
cfm tail <w> [--seconds N] [--json]
cfm secret put <w> KEY [--stdin] | bulk <w> file | list <w> | delete <w> KEY
cfm kv list | create <title> | keys <ns> [--prefix p] | get <ns> k | put <ns> k [v|--file f|--stdin] [--ttl s] | delete <ns> k | bulk-put <ns> f.json | bulk-delete <ns> f.json | delete-ns <ns>
cfm d1 list | create <name> | info <db> | query <db> "SQL" [--file f.sql] | delete <db>
cfm r2 list | create <bucket> [--public] | public <bucket> | ls <bucket> [--prefix p] | get <bucket> <key> [-o f] | put <bucket> <file-or-dir> [--key k|--prefix p] | rm <bucket> <key> | delete <bucket>
cfm r2 upload <bucket> <bigfile>        # resumable multipart; needs the user to run `cfm accounts r2 <alias>` once
cfm dns zones | list <zone> | add <zone> <name> <content> [--type A|CNAME] [--proxied] [--update] | delete <zone> <id|name> | purge <zone> [--url U]
cfm domain <hostname> <worker>  |  cfm domains list|remove  |  cfm routes list|add|delete <zone>
cfm redirects list <zone>
cfm redirects media-set <zone> <hostname> <origin-base-url> [--status 302|307] [--dry-run]
```
`dns add` refuses to overwrite an existing record that points elsewhere unless `--update` is passed.
`kv put --stdin` reads raw bytes from standard input, avoiding secret values in command arguments or temporary files when copying KV data.
`redirects media-set` creates or updates only its named zone-level Single Redirect rule. It redirects `/live/`, `/movie/`, `/movies/`, `/vod/`, and `/series/` paths to the origin base URL, preserving path and query string. It does not handle bare legacy stream paths. Run `--dry-run` before changing a live target. Cloudflare token needs Dynamic URL Redirects permissions.

## Passing a secret value without a prompt
`printf '%s' "$VALUE" | cfm secret put <worker> KEY --stdin` (value never appears in argv). Prefer generating a fresh random value per project and telling the user where it is saved.
