#!/usr/bin/env python3
"""cfm - multi-account Cloudflare CLI. Stdlib only. Tokens are DPAPI-encrypted at rest."""
import argparse, base64, ctypes, getpass, hashlib, hmac, json, mimetypes, os, re, secrets, socket, ssl, subprocess, sys, time, tomllib
import urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from ctypes import wintypes
from datetime import datetime, timedelta, timezone
from pathlib import Path

VERSION = "1.5.0"
API = "https://api.cloudflare.com/client/v4"
ENTROPY = b"cfm.store.v1"
HERE = Path(__file__).resolve().parent
_secrets = []

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass


class CfError(Exception):
    pass


def redact(text):
    text = str(text)
    for s in _secrets:
        if s:
            text = text.replace(s, "[redacted]")
    return text


def die(msg, code=1):
    print("error: " + redact(msg), file=sys.stderr)
    sys.exit(code)


# ---------- DPAPI-encrypted account store ----------

class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data, protect):
    if os.name != "nt":
        die("this tool needs Windows (DPAPI)")
    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    keep = []

    def blob(b):
        buf = ctypes.create_string_buffer(b, len(b))
        keep.append(buf)
        return _Blob(len(b), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))

    inb, ent, out = blob(data), blob(ENTROPY), _Blob()
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(ctypes.byref(inb), None, ctypes.byref(ent), None, None, 0, ctypes.byref(out))
    if not ok:
        die("cannot decrypt the account store (different Windows user or machine?); a previous copy may exist as d.bak")
    res = ctypes.string_at(out.pbData, out.cbData)
    kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))
    return res


def store_dir():
    loc = HERE / "loc"
    if loc.exists():
        p = Path(loc.read_text(encoding="utf-8").strip())
    else:
        base = Path(os.environ.get("APPDATA", str(Path.home())))
        p = base / ("S" + secrets.token_hex(6))
        loc.write_text(str(p), encoding="utf-8")
    p.mkdir(parents=True, exist_ok=True)
    return p


def store_file():
    return store_dir() / "d.bin"


def load_store():
    f = store_file()
    if not f.exists():
        return {"default": None, "accounts": {}}
    return json.loads(_dpapi(f.read_bytes(), False).decode("utf-8"))


def save_store(data):
    f = store_file()
    blob = _dpapi(json.dumps(data).encode("utf-8"), True)
    tmp = f.with_suffix(".tmp")
    tmp.write_bytes(blob)
    if f.exists():
        f.with_suffix(".bak").write_bytes(f.read_bytes())
    tmp.replace(f)


def get_account(alias):
    st = load_store()
    alias = alias or st.get("default")
    if not alias:
        die("no account selected; run 'cfm accounts add <alias>' or pass --account")
    acc = st["accounts"].get(alias)
    if not acc:
        die(f"unknown account '{alias}'; run 'cfm accounts list'")
    _secrets.append(acc["token"])
    if acc.get("r2"):
        _secrets.extend(acc["r2"].values())
    return alias, acc


# ---------- Cloudflare API ----------

def api(acc, method, path, body=None, data=None, ctype=None, query=None, raw=False, full=False):
    url = API + path + ("?" + urllib.parse.urlencode(query) if query else "")
    headers = {"User-Agent": "cfm/" + VERSION}
    if acc.get("global_key"):  # only while minting a token; a global key is never saved
        headers.update({"X-Auth-Email": acc["email"], "X-Auth-Key": acc["global_key"]})
    else:
        headers["Authorization"] = "Bearer " + acc["token"]
    payload = data
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        ctype = "application/json"
    if ctype:
        headers["Content-Type"] = ctype
    for attempt in range(3):
        req = urllib.request.Request(url, data=payload, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                content = r.read()
        except urllib.error.HTTPError as e:
            content = e.read()
            if e.code in (429, 500, 502, 503) and attempt < 2:
                time.sleep(2 * (attempt + 1))
                continue
            try:
                errs = json.loads(content).get("errors")
            except ValueError:
                raise CfError(f"{method} {path}: HTTP {e.code}")
            raise CfError(f"{method} {path}: HTTP {e.code} {json.dumps(errs)}")
        except urllib.error.URLError as e:
            raise CfError(f"{method} {path}: {e.reason}")
        if raw:
            return content
        try:
            j = json.loads(content)
        except ValueError:
            raise CfError(f"{method} {path}: response was not JSON")
        if not j.get("success", False):
            raise CfError(f"{method} {path}: {json.dumps(j.get('errors'))}")
        return j if full else j.get("result")
    raise CfError("request failed")


def api_all(acc, path, query=None, per_page=100):
    out, page = [], 1
    while True:
        j = api(acc, "GET", path, query={**(query or {}), "page": page, "per_page": per_page}, full=True)
        batch = j.get("result") or []
        out += batch
        total = (j.get("result_info") or {}).get("total_pages")
        if (total and page >= total) or (not total and len(batch) < per_page) or not batch:
            return out
        page += 1


def aid(acc):
    return acc["id"]


def multipart(parts):
    boundary = "cfm" + secrets.token_hex(12)
    out = b""
    for name, filename, ctype, content in parts:
        disp = f'form-data; name="{name}"' + (f'; filename="{filename}"' if filename else "")
        out += (f"--{boundary}\r\nContent-Disposition: {disp}\r\nContent-Type: {ctype}\r\n\r\n").encode()
        out += (content if isinstance(content, bytes) else content.encode("utf-8")) + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return out, f"multipart/form-data; boundary={boundary}"


def confirm(prompt, expected, yes=False):
    if yes:
        return
    if input(f"{prompt} type '{expected}' to confirm: ").strip() != expected:
        die("cancelled")


# ---------- accounts ----------

def verify_token(token, account_id):
    acc = {"token": token, "id": account_id}
    for path in ("/user/tokens/verify", f"/accounts/{account_id}/tokens/verify"):
        try:
            r = api(acc, "GET", path)
            if r and r.get("status") == "active":
                return True
        except CfError:
            continue
    return False


def read_global_key(a):
    """Return (email, key) from --key-file / --key-stdin (email line, then key line) or hidden prompts."""
    if a.key_file or a.key_stdin:
        text = Path(a.key_file).read_text(encoding="utf-8-sig") if a.key_file else sys.stdin.read()
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        email = a.email or (lines.pop(0) if len(lines) == 2 else None)
        if len(lines) != 1 or not email or "@" not in email:
            die("expected the account email on line 1 and the Global API Key on line 2 (or only the key with --email)")
        return email, lines[0]
    return (a.email or input("Cloudflare login email: ").strip(),
            getpass.getpass("Global API Key (input hidden): ").strip())


def full_access_policies(groups, account_id, user_id):
    """Every permission group the API offers, limited to one account, its zones and this user."""
    root = "com.cloudflare.api"
    scopes = (
        (f"{root}.account", {f"{root}.account.{account_id}": "*"}),
        (f"{root}.account.zone", {f"{root}.account.{account_id}": {f"{root}.account.zone.*": "*"}}),
        (f"{root}.user", {f"{root}.user.{user_id}": "*"}),
    )
    policies = []
    for scope, resources in scopes:
        ids = [{"id": g["id"]} for g in groups if scope in g.get("scopes", [])]
        if ids:
            policies.append({"effect": "allow", "resources": resources, "permission_groups": ids})
    return policies


def mint_account(a, st):
    if a.alias in st["accounts"] and not a.force:
        die(f"'{a.alias}' exists; use --force to overwrite")
    if a.expires_days is not None and a.expires_days < 1:
        die("--expires-days must be at least 1")
    email, key = read_global_key(a)
    _secrets.append(key)
    auth = {"email": email, "global_key": key}
    user_id = api(auth, "GET", "/user")["id"]
    accounts = api_all(auth, "/accounts", per_page=50)
    if a.account_id:
        accounts = [x for x in accounts if x["id"] == a.account_id]
    if len(accounts) != 1:
        if a.account_id or not accounts:
            die("this login cannot access that account" if a.account_id else "this login has no accounts")
        die("this login has several accounts; pick one with --account-id:\n" +
            "\n".join(f"  {x['id']}  {x['name']}" for x in accounts))
    account_id = accounts[0]["id"]
    policies = full_access_policies(api(auth, "GET", "/user/tokens/permission_groups"), account_id, user_id)
    if not policies:
        die("Cloudflare returned no permission groups")
    body = {"name": a.token_name, "policies": policies}
    if a.expires_days:
        body["expires_on"] = (datetime.now(timezone.utc) + timedelta(days=a.expires_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    count = sum(len(p["permission_groups"]) for p in policies)
    if a.dry_run:
        print(f"would create token '{a.token_name}' with {count} permissions on account {account_id}")
        print("(dry run; nothing created)")
        return
    made = api(auth, "POST", "/user/tokens", body=body)
    _secrets.append(made["value"])
    try:
        for attempt in range(4):  # a new token can take a moment to become valid
            if verify_token(made["value"], account_id):
                break
            time.sleep(attempt + 1)
        else:
            raise CfError("new token failed verification")
        st["accounts"][a.alias] = {"id": account_id, "token": made["value"]}
        st["default"] = st["default"] or a.alias
        save_store(st)
    except BaseException:  # never leave a live full-access token behind that nobody holds
        try:
            api(auth, "DELETE", f"/user/tokens/{made['id']}")
            print("not saved; the new token was deleted again", file=sys.stderr)
        except CfError:
            print(f"not saved; delete token {made['id']} in the Cloudflare dashboard", file=sys.stderr)
        raise
    print(f"created token '{a.token_name}' ({made['id']}) with {count} permissions on account {account_id}")
    print(f"saved '{a.alias}' (encrypted)" + (" and set as default" if st["default"] == a.alias else ""))


def cmd_accounts(a):
    st = load_store()
    if a.sub == "mint":
        return mint_account(a, st)
    if a.sub == "add":
        alias = a.alias
        if alias in st["accounts"] and not a.force:
            die(f"'{alias}' exists; use --force to overwrite")
        if a.token_stdin:
            if not a.account_id:
                die("--token-stdin needs --account-id")
            token = sys.stdin.readline().strip()
        else:
            token = getpass.getpass("API token (input hidden): ").strip()
        _secrets.append(token)
        account_id = a.account_id or input("Cloudflare account ID: ").strip()
        if not verify_token(token, account_id):
            die("token verification failed; not saved")
        st["accounts"][alias] = {"id": account_id, "token": token}
        if not st["default"]:
            st["default"] = alias
        save_store(st)
        print(f"saved '{alias}' (encrypted)" + (" and set as default" if st["default"] == alias else ""))
    elif a.sub == "list":
        if not st["accounts"]:
            print("no accounts; run 'cfm accounts add <alias>'")
        for alias, acc in st["accounts"].items():
            r2 = " r2" if acc.get("r2") else ""
            print(f"{'*' if alias == st['default'] else ' '} {alias:20} {acc['id']}{r2}")
    elif a.sub == "use":
        if a.alias not in st["accounts"]:
            die(f"unknown account '{a.alias}'")
        st["default"] = a.alias
        save_store(st)
        print(f"default account: {a.alias}")
    elif a.sub == "remove":
        if st["accounts"].pop(a.alias, None) is None:
            die(f"unknown account '{a.alias}'")
        if st["default"] == a.alias:
            st["default"] = next(iter(st["accounts"]), None)
        save_store(st)
        print(f"removed '{a.alias}'")
    elif a.sub == "r2":
        acc = st["accounts"].get(a.alias)
        if not acc:
            die(f"unknown account '{a.alias}'")
        print("R2 S3 credentials (Cloudflare dashboard -> R2 -> Manage R2 API Tokens)")
        key = input("Access Key ID: ").strip()
        secret = getpass.getpass("Secret Access Key (input hidden): ").strip()
        if not key or not secret:
            die("both values are required")
        acc["r2"] = {"key": key, "secret": secret}
        save_store(st)
        print(f"R2 credentials saved for '{a.alias}' (encrypted)")
    elif a.sub == "check":
        for alias, acc in st["accounts"].items():
            if a.alias and alias != a.alias:
                continue
            _secrets.append(acc["token"])
            print(f"{alias}: {'ok' if verify_token(acc['token'], acc['id']) else 'FAILED'}")


def cmd_whoami(a):
    alias, acc = get_account(a.account)
    ok = verify_token(acc["token"], acc["id"])
    print(f"account: {alias}\naccount id: {acc['id']}\ntoken: {'active' if ok else 'INVALID'}")


# ---------- workers ----------

def cmd_workers(a):
    _, acc = get_account(a.account)
    base = f"/accounts/{aid(acc)}/workers/scripts"
    if a.sub == "list":
        for w in api(acc, "GET", base):
            print(w["id"])
    elif a.sub == "info":
        st = api(acc, "GET", f"{base}/{a.name}/settings") or {}
        print(f"worker: {a.name}\ncompatibility_date: {st.get('compatibility_date')}")
        for b in st.get("bindings") or []:
            print(f"  {b.get('type'):16} {b.get('name')}")
        try:
            crons = [s["cron"] for s in (api(acc, "GET", f"{base}/{a.name}/schedules") or {}).get("schedules", [])]
            if crons:
                print("crons: " + ", ".join(crons))
        except CfError:
            pass
        try:
            sub = api(acc, "GET", f"/accounts/{aid(acc)}/workers/subdomain")["subdomain"]
            print(f"url: https://{a.name}.{sub}.workers.dev")
        except (CfError, KeyError, TypeError):
            pass
    elif a.sub == "deployments":
        for d in (api(acc, "GET", f"{base}/{a.name}/deployments") or {}).get("deployments", []):
            vers = ", ".join(f"{v['version_id'][:8]}@{v['percentage']}%" for v in d.get("versions", []))
            print(f"{d['created_on'][:19]}  {d.get('source', ''):10} {vers}")
    elif a.sub == "rollback":
        deps = (api(acc, "GET", f"{base}/{a.name}/deployments") or {}).get("deployments", [])
        singles = [d["versions"][0]["version_id"] for d in deps if len(d.get("versions", [])) == 1]
        if a.version:
            target = next((v for v in singles if v.startswith(a.version)), None)
        else:
            target = next((v for v in singles if v != (singles[0] if singles else None)), None)
        if not target:
            die("no earlier version to roll back to (see: cfm workers deployments <name>)")
        confirm(f"roll '{a.name}' back to version {target[:8]}?", a.name, a.yes)
        api(acc, "POST", f"{base}/{a.name}/deployments",
            body={"strategy": "percentage", "versions": [{"percentage": 100, "version_id": target}],
                  "annotations": {"workers/message": "rollback via cfm"}})
        print(f"rolled back to {target[:8]}")
    elif a.sub == "delete":
        confirm(f"delete worker '{a.name}'?", a.name, a.yes)
        api(acc, "DELETE", f"{base}/{a.name}", query={"force": "true"})
        print("deleted")


def build_bindings(cfg):
    b = []
    for k, v in (cfg.get("vars") or {}).items():
        b.append({"type": "json", "name": k, "json": v} if isinstance(v, (dict, list))
                 else {"type": "plain_text", "name": k, "text": str(v)})
    for kv in cfg.get("kv_namespaces") or []:
        b.append({"type": "kv_namespace", "name": kv["binding"], "namespace_id": kv["id"]})
    for r in cfg.get("r2_buckets") or []:
        b.append({"type": "r2_bucket", "name": r["binding"], "bucket_name": r["bucket_name"]})
    for d in cfg.get("d1_databases") or []:
        b.append({"type": "d1", "name": d["binding"], "id": d["database_id"]})
    for s in cfg.get("services") or []:
        b.append({"type": "service", "name": s["binding"], "service": s["service"],
                  **({"environment": s["environment"]} if s.get("environment") else {})})
    if (cfg.get("ai") or {}).get("binding"):
        b.append({"type": "ai", "name": cfg["ai"]["binding"]})
    for q in (cfg.get("queues") or {}).get("producers", []):
        b.append({"type": "queue", "name": q["binding"], "queue_name": q["queue"]})
    for ds in cfg.get("analytics_engine_datasets") or []:
        b.append({"type": "analytics_engine", "name": ds["binding"], "dataset": ds.get("dataset", ds["binding"])})
    for h in cfg.get("hyperdrive") or []:
        b.append({"type": "hyperdrive", "name": h["binding"], "id": h["id"]})
    for v in cfg.get("vectorize") or []:
        b.append({"type": "vectorize", "name": v["binding"], "index_name": v["index_name"]})
    return b


_SECRETISH = re.compile(r"PASS|SECRET|TOKEN|KEY|PRIVATE", re.I)


def redact_bindings(bindings):
    return [{**b, "text": "<redacted>"} if b["type"] == "secret_text"
            or (b["type"] == "plain_text" and _SECRETISH.search(b["name"])) else b for b in bindings]


def find_service_account(root, override):
    if override:
        p = Path(override)
        if not p.is_file():
            die(f"--service-account file not found: {p}")
        return p
    found = sorted(root.glob("*firebase-adminsdk*.json"))
    if len(found) > 1:
        die("several *firebase-adminsdk*.json files here; pass --service-account <path>:\n  "
            + "\n  ".join(map(str, found)))
    return found[0] if found else None


def service_account_bindings(path):
    d = json.loads(path.read_text(encoding="utf-8"))
    missing = [k for k in ("project_id", "client_email", "private_key") if not d.get(k)]
    if missing:
        die(f"{path} is missing: {', '.join(missing)}")
    _secrets.append(d["private_key"])
    return [
        {"type": "plain_text", "name": "FIREBASE_PROJECT_ID", "text": d["project_id"]},
        {"type": "plain_text", "name": "FIREBASE_CLIENT_EMAIL", "text": d["client_email"]},
        {"type": "secret_text", "name": "FIREBASE_PRIVATE_KEY", "text": d["private_key"]},
    ]


MOD_TYPES = {".js": "application/javascript+module", ".mjs": "application/javascript+module",
             ".json": "application/json", ".wasm": "application/wasm", ".txt": "text/plain",
             ".html": "text/plain", ".md": "text/plain", ".bin": "application/octet-stream"}
_IMPORT = re.compile(r"""(?:from|import)\s+["'](\.[^"']+)["']|import\(\s*["'](\.[^"']+)["']\s*\)""")


def collect_es_modules(main_path):
    modules, queue, seen = {}, [main_path], set()
    while queue:
        p = queue.pop()
        if p in seen:
            continue
        seen.add(p)
        if not p.is_file():
            die(f"missing module: {p}")
        data = p.read_bytes()
        modules[p] = data
        if p.suffix.lower() not in (".js", ".mjs"):
            continue
        for m in _IMPORT.finditer(data.decode("utf-8", "replace")):
            spec = m.group(1) or m.group(2)
            if Path(spec).suffix.lower() not in MOD_TYPES:
                spec += ".js"
            queue.append((p.parent / spec).resolve())
    return modules


_CTYPES = {".html": "text/html", ".htm": "text/html", ".css": "text/css", ".js": "application/javascript",
           ".mjs": "application/javascript", ".json": "application/json", ".xml": "application/xml",
           ".txt": "text/plain", ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg",
           ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp", ".avif": "image/avif",
           ".ico": "image/x-icon", ".woff": "font/woff", ".woff2": "font/woff2", ".wasm": "application/wasm",
           ".webmanifest": "application/manifest+json", ".pdf": "application/pdf", ".mp4": "video/mp4"}


def content_type(name):
    return _CTYPES.get(Path(name).suffix.lower()) or mimetypes.guess_type(name)[0] or "application/octet-stream"


def collect_assets(assets_dir):
    out = {}
    for p in sorted(assets_dir.rglob("*")):
        if p.is_file():
            content = p.read_bytes()
            out["/" + p.relative_to(assets_dir).as_posix()] = {
                "hash": hashlib.sha256(content).hexdigest()[:32],
                "size": len(content),
                "bytes": content,
                "ctype": content_type(p.name),
            }
    return out


def upload_assets(acc, script, assets):
    manifest = {p: {"hash": x["hash"], "size": x["size"]} for p, x in assets.items()}
    s = api(acc, "POST", f"/accounts/{aid(acc)}/workers/scripts/{script}/assets-upload-session",
            body={"manifest": manifest}) or {}
    jwt, buckets = s.get("jwt"), s.get("buckets") or []
    by_hash = {x["hash"]: x for x in assets.values()}
    print(f"  assets: {len(manifest)} file(s), {sum(len(b) for b in buckets)} to upload")
    for i, bucket in enumerate(buckets, 1):
        if not bucket:
            continue
        body, ctype = multipart([(h, h, by_hash[h]["ctype"], base64.b64encode(by_hash[h]["bytes"]))
                                 for h in bucket])
        res = api({"token": jwt, "id": acc["id"]}, "POST", f"/accounts/{aid(acc)}/workers/assets/upload",
                  data=body, ctype=ctype, query={"base64": "true"})
        print(f"  uploaded bucket {i}/{len(buckets)}")
        if res and res.get("jwt"):
            jwt = res["jwt"]
    if not jwt:
        die("asset upload finished without a completion token")
    return jwt


def pick_deploy_account(a, cfg):
    """-> (alias, account, problem). The toml's account_id picks the matching saved account when none
    was named; a mismatch between the toml and the chosen account is reported as a problem."""
    st = load_store()
    toml_id = cfg.get("account_id")
    alias = a.account
    if not alias and toml_id and not a.force_account:
        matches = [k for k, v in st["accounts"].items() if v["id"] == toml_id]
        if matches:
            alias = matches[0]
        else:
            return None, None, (f"wrangler.toml names account {toml_id}, which is not a saved account: "
                                f"'cfm accounts add <alias> --account-id {toml_id}', or pass -a / --force-account")
    alias, acc = get_account(alias)
    if toml_id and acc["id"] != toml_id and not a.force_account:
        return alias, acc, (f"wrangler.toml names account {toml_id} but '{alias}' is {acc['id']}: "
                            "deploying would create/overwrite the worker in the wrong account "
                            "(use -a <alias of that account>, or --force-account)")
    return alias, acc, None


def sync_routes(acc, name, cfg):
    routes = cfg.get("routes") or ([cfg["route"]] if cfg.get("route") else [])
    for r in routes:
        r = {"pattern": r} if isinstance(r, str) else r
        pattern = r["pattern"]
        zid, _ = find_zone(acc, r.get("zone_name") or pattern.split("/")[0].lstrip("*."))
        if r.get("custom_domain"):
            api(acc, "PUT", f"/accounts/{aid(acc)}/workers/domains",
                body={"hostname": pattern, "service": name, "zone_id": zid, "environment": "production"})
            print(f"custom domain: {pattern}")
            continue
        base = f"/zones/{zid}/workers/routes"
        hit = next((x for x in api(acc, "GET", base) or [] if x["pattern"] == pattern), None)
        if hit:
            api(acc, "PUT", f"{base}/{hit['id']}", body={"pattern": pattern, "script": name})
        else:
            api(acc, "POST", base, body={"pattern": pattern, "script": name})
        print(f"route: {pattern}")


def cmd_deploy(a):
    cfg_path = Path(a.config).resolve()
    if not cfg_path.exists():
        die(f"{cfg_path} not found")
    cfg = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    if a.env:
        envcfg = (cfg.get("env") or {}).get(a.env)
        if envcfg is None:
            die(f"no [env.{a.env}] in {cfg_path.name}")
        cfg = {**cfg, **envcfg, "name": envcfg.get("name") or f"{cfg.get('name')}-{a.env}"}
    name = a.name or cfg.get("name")
    main = cfg.get("main")
    assets_cfg = cfg.get("assets") or {}
    if not name or not (main or assets_cfg.get("directory")):
        die("wrangler.toml needs 'name' and 'main' (or an [assets] directory)")
    root = cfg_path.parent
    modules, main_name = {}, None
    if main:
        main_path = (root / main).resolve()
        if not main_path.is_file():
            die(f"{main_path} not found")
        found = collect_es_modules(main_path)
        base = Path(os.path.commonpath([str(p.parent) for p in found]))
        modules = {p.relative_to(base).as_posix(): c for p, c in found.items()}
        main_name = main_path.relative_to(base).as_posix()
    bindings = build_bindings(cfg)
    sa = find_service_account(root, a.service_account)
    if sa:
        bindings += service_account_bindings(sa)
        print(f"firebase service account: {sa.name}")
    assets_dir = (root / assets_cfg["directory"]).resolve() if assets_cfg.get("directory") else None
    if assets_cfg.get("binding"):
        bindings.append({"type": "assets", "name": assets_cfg["binding"]})
    assets = {}
    if assets_dir and not a.no_assets:
        if not assets_dir.is_dir():
            die(f"assets directory not found: {assets_dir}")
        assets = collect_assets(assets_dir)
    assets_conf = {k: v for k, v in assets_cfg.items()
                   if k in ("html_handling", "not_found_handling", "run_worker_first")}
    for fname in ("_headers", "_redirects"):
        if assets_dir and not a.no_assets and (assets_dir / fname).is_file():
            assets_conf[fname] = (assets_dir / fname).read_text(encoding="utf-8")
    meta = {
        "compatibility_date": cfg.get("compatibility_date", time.strftime("%Y-%m-%d")),
        "bindings": bindings,
        "keep_bindings": ["secret_text", "secret_key"],
    }
    if main_name:
        meta["main_module"] = main_name
    for k in ("compatibility_flags", "limits", "placement", "observability"):
        if cfg.get(k):
            meta[k] = cfg[k]
    for unsupported in ("durable_objects", "migrations"):
        if cfg.get(unsupported):
            print(f"warning: [{unsupported}] is not supported by cfm and will be ignored", file=sys.stderr)
    if a.dry_run and not load_store()["accounts"]:
        alias, acc, problem = None, None, None
    else:
        alias, acc, problem = pick_deploy_account(a, cfg)
    if a.dry_run:
        shown = {**meta, "bindings": redact_bindings(bindings)}
        if assets:
            shown["assets"] = {"jwt": "<completion-token>", **({"config": assets_conf} if assets_conf else {})}
        print(json.dumps({"worker": name, "modules": sorted(modules),
                          "assets": len(assets), "metadata": shown}, indent=2))
        print(f"target account: {alias or '(not resolved)'}")
        if problem:
            print(f"WARNING: {redact(problem)}")
        print("(dry run; nothing sent)")
        return
    if problem:
        die(problem)
    for b in bindings:
        if b["type"] == "secret_text":
            _secrets.append(b["text"])
    print(f"deploying '{name}' to account '{alias}'")
    try:
        if pages_project(acc, name):
            print(f"warning: a Pages project named '{name}' also exists. This deploys a separate Worker; "
                  "to publish to Pages use 'cfm pages deploy'", file=sys.stderr)
    except CfError:
        pass  # token without Pages permission
    if assets:
        meta["assets"] = {"jwt": upload_assets(acc, name, assets)}
        if assets_conf:
            meta["assets"]["config"] = assets_conf
    body, ctype = multipart(
        [("metadata", None, "application/json", json.dumps(meta))]
        + [(n, n, MOD_TYPES.get(Path(n).suffix.lower(), MOD_TYPES[".js"]), c) for n, c in modules.items()])
    api(acc, "PUT", f"/accounts/{aid(acc)}/workers/scripts/{name}", data=body, ctype=ctype)
    wd = cfg.get("workers_dev", True)
    if not a.no_subdomain and ("workers_dev" in cfg or wd):
        api(acc, "POST", f"/accounts/{aid(acc)}/workers/scripts/{name}/subdomain", body={"enabled": bool(wd)})
    crons = (cfg.get("triggers") or {}).get("crons")
    if crons is not None:
        api(acc, "PUT", f"/accounts/{aid(acc)}/workers/scripts/{name}/schedules",
            body=[{"cron": c} for c in crons])
    sync_routes(acc, name, cfg)
    if wd:
        try:
            sub = api(acc, "GET", f"/accounts/{aid(acc)}/workers/subdomain")["subdomain"]
            print(f"live: https://{name}.{sub}.workers.dev")
            return
        except (CfError, KeyError, TypeError):
            pass
    print("deployed")


# ---------- BLAKE3 (Pages identifies files by it; the stdlib has none) ----------

_B3_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_B3_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_MIX = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))


def _b3_compress(cv, m, counter, length, flags):
    v = [*cv, *_B3_IV[:4], counter & 0xFFFFFFFF, counter >> 32, length, flags]
    for _ in range(7):
        for i, (a, b, c, d) in enumerate(_B3_MIX):
            for x, r1, r2 in ((m[2 * i], 16, 12), (m[2 * i + 1], 8, 7)):
                v[a] = (v[a] + v[b] + x) & 0xFFFFFFFF
                t = v[d] ^ v[a]
                v[d] = ((t >> r1) | (t << (32 - r1))) & 0xFFFFFFFF
                v[c] = (v[c] + v[d]) & 0xFFFFFFFF
                t = v[b] ^ v[c]
                v[b] = ((t >> r2) | (t << (32 - r2))) & 0xFFFFFFFF
        m = [m[p] for p in _B3_PERM]
    return [v[i] ^ v[i + 8] for i in range(8)]


def _b3_words(block):
    block = bytes(block).ljust(64, b"\0")
    return [int.from_bytes(block[i:i + 4], "little") for i in range(0, 64, 4)]


def _b3_node(data, chunk):
    """Inputs of the final compression for this subtree: (cv, words, counter, length, flags)."""
    if len(data) <= 1024:
        cv, flags = _B3_IV, 1  # CHUNK_START
        last = max(0, (len(data) - 1) // 64)
        for i in range(last):
            cv = _b3_compress(cv, _b3_words(data[64 * i:64 * i + 64]), chunk, 64, flags)
            flags = 0
        tail = data[64 * last:]
        return cv, _b3_words(tail), chunk, len(tail), flags | 2  # CHUNK_END
    left = 1 << (((len(data) - 1) // 1024).bit_length() - 1)
    words = (_b3_compress(*_b3_node(data[:left * 1024], chunk))
             + _b3_compress(*_b3_node(data[left * 1024:], chunk + left)))
    return _B3_IV, words, 0, 64, 4  # PARENT


def blake3_hex(data):
    cv, words, _, length, flags = _b3_node(memoryview(data), 0)
    return b"".join(w.to_bytes(4, "little") for w in _b3_compress(cv, words, 0, length, flags | 8)).hex()


# ---------- Pages (Direct Upload) ----------

PAGES_SKIP = {"_worker.js", "_redirects", "_headers", "_routes.json"}
PAGES_SKIP_DIRS = {"node_modules", ".git", ".wrangler", "functions"}
PAGES_MAX_FILE = 25 * 1024 * 1024
PAGES_BUCKET_BYTES, PAGES_BUCKET_FILES = 30 * 1024 * 1024, 1000


def pages_hash(content, name):
    """Same key wrangler computes: blake3(base64(content) + extension)."""
    return blake3_hex(base64.b64encode(content) + Path(name).suffix[1:].encode("utf-8"))[:32]


def collect_pages(root):
    files = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root)
        if (not p.is_file() or rel.as_posix() in PAGES_SKIP or p.name == ".DS_Store"
                or PAGES_SKIP_DIRS.intersection(rel.parts[:-1])):
            continue
        if p.stat().st_size > PAGES_MAX_FILE:
            die(f"{p} is over 25 MiB, the Pages limit per file")
        files["/" + rel.as_posix()] = {"path": p, "size": p.stat().st_size,
                                       "hash": pages_hash(p.read_bytes(), p.name), "ctype": content_type(p.name)}
    if not files:
        die(f"no files to deploy in {root}")
    if len(files) > 20000:
        die("more than 20,000 files, the Pages limit")
    return files


def pages_base(acc):
    return f"/accounts/{aid(acc)}/pages/projects"


def pages_all(acc, path, query=None):
    """Pages list endpoints reject large per_page values, so keep the server's page size."""
    out, page = [], 1
    while True:
        j = api(acc, "GET", path, query={**(query or {}), "page": page}, full=True)
        batch = j.get("result") or []
        out += batch
        total = (j.get("result_info") or {}).get("total_pages") or 1
        if page >= total or not batch:
            return out
        page += 1


def pages_project(acc, name):
    """-> the project, or None when it does not exist."""
    try:
        return api(acc, "GET", f"{pages_base(acc)}/{name}")
    except CfError as e:
        if "HTTP 404" in str(e):
            return None
        raise


def pages_upload(acc, project, files):
    token = api(acc, "GET", f"{pages_base(acc)}/{project}/upload-token")["jwt"]
    _secrets.append(token)
    up = {"token": token, "id": acc["id"]}
    by_hash = {f["hash"]: f for f in files.values()}
    missing = api(up, "POST", "/pages/assets/check-missing", body={"hashes": list(by_hash)}) or []
    print(f"  {len(files)} file(s), {len(missing)} to upload")
    buckets, size = [[]], 0
    for h in missing:
        if buckets[-1] and (size + by_hash[h]["size"] > PAGES_BUCKET_BYTES or len(buckets[-1]) >= PAGES_BUCKET_FILES):
            buckets.append([])
            size = 0
        buckets[-1].append(h)
        size += by_hash[h]["size"]
    for i, bucket in enumerate((b for b in buckets if b), 1):
        api(up, "POST", "/pages/assets/upload", body=[
            {"key": h, "value": base64.b64encode(by_hash[h]["path"].read_bytes()).decode(),
             "metadata": {"contentType": by_hash[h]["ctype"]}, "base64": True} for h in bucket])
        print(f"  uploaded batch {i}/{len(buckets)}")
    api(up, "POST", "/pages/assets/upsert-hashes", body={"hashes": list(by_hash)})


def pages_deploy(a):
    cfg, cfg_path = {}, None
    if a.config or not a.directory:
        cfg_path = Path(a.config or "wrangler.toml").resolve()
        if not cfg_path.is_file():
            die(f"{cfg_path} not found; give a directory: cfm pages deploy <dir> --project <name>")
        cfg = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    output = a.directory or (cfg.get("pages_build_output_dir") and cfg_path.parent / cfg["pages_build_output_dir"])
    if not output:
        die("no directory given and no pages_build_output_dir in the toml")
    root = Path(output).resolve()
    if not root.is_dir():
        die(f"directory not found: {root}")
    project = a.project or cfg.get("name")
    if not project:
        die("pass --project <name>")
    if (root / "_worker.js").exists() or any((d / "functions").is_dir() for d in (root, root.parent)):
        if not a.static_only:
            die("this site has Pages Functions (_worker.js or functions/), which cfm cannot build; "
                "use wrangler, or pass --static-only to publish without them")
    files = collect_pages(root)
    extras = [n for n in ("_headers", "_redirects") if (root / n).is_file()]
    if a.dry_run and not load_store()["accounts"]:
        alias, acc, problem = None, None, None
    else:
        alias, acc, problem = pick_deploy_account(a, cfg)
    if a.dry_run:
        for path, f in files.items():
            print(f"  {f['size']:>10,}  {path}")
        print(f"project: {project}\nbranch: {a.branch or '(production branch)'}\nconfig files: {', '.join(extras) or 'none'}")
        print(f"target account: {alias or '(not resolved)'}")
        if problem:
            print(f"WARNING: {redact(problem)}")
        print("(dry run; nothing sent)")
        return
    if problem:
        die(problem)
    info = pages_project(acc, project)
    if not info:
        if not a.create:
            die(f"no Pages project '{project}' in account '{alias}' (see: cfm pages list; or pass --create)")
        info = api(acc, "POST", pages_base(acc), body={"name": project, "production_branch": a.branch or "main"})
        print(f"created Pages project '{project}'")
    branch = a.branch or info.get("production_branch") or "main"
    kind = "production" if branch == info.get("production_branch") else "preview"
    print(f"deploying '{project}' ({kind}, branch {branch}) to account '{alias}'")
    pages_upload(acc, project, files)
    parts = [("manifest", None, "application/json", json.dumps({p: f["hash"] for p, f in files.items()})),
             ("branch", None, "text/plain", branch)]
    if a.message:
        parts.append(("commit_message", None, "text/plain", a.message))
    parts += [(n, n, "text/plain", (root / n).read_bytes()) for n in extras]
    body, ctype = multipart(parts)
    d = api(acc, "POST", f"{pages_base(acc)}/{project}/deployments", data=body, ctype=ctype)
    print(f"deployed {d.get('id', '')[:8]}: {d.get('url')}")
    if kind == "production":
        hosts = info.get("domains") or [info.get("subdomain")]
        print("live: " + ", ".join(f"https://{h}" for h in hosts if h))


def pages_domain_add(acc, info, hostname):
    project = info["name"]
    base = f"{pages_base(acc)}/{project}/domains"
    if any(d["name"] == hostname for d in api(acc, "GET", base) or []):
        print(f"{hostname} is already attached")
    else:
        api(acc, "POST", base, body={"name": hostname})
        print(f"attached {hostname} to Pages project '{project}'")
    target = info["subdomain"]
    zone = lookup_zone(acc, hostname)
    if not zone:
        print(f"zone is not in this account: create a CNAME {hostname} -> {target} at your DNS host")
        return
    records = f"/zones/{zone[0]}/dns_records"
    existing = [r for r in api(acc, "GET", records, query={"name": hostname}) or []
                if r["type"] in ("A", "AAAA", "CNAME")]
    if not existing:
        api(acc, "POST", records, body={"type": "CNAME", "name": hostname, "content": target, "proxied": True, "ttl": 1})
        print(f"created DNS record {hostname} -> {target}")
    elif all(r["type"] == "CNAME" and r["content"] == target for r in existing):
        print("DNS record already correct")
    else:
        print(f"DNS not changed: {hostname} points to {', '.join(r['content'] for r in existing)}; "
              f"it must be a CNAME to {target} (cfm dns add ... --update)")


def cmd_pages(a):
    if a.sub == "deploy":
        return pages_deploy(a)
    _, acc = get_account(a.account)
    base = pages_base(acc)
    if a.sub == "list":
        for p in pages_all(acc, base):
            print(f"{p['name']:30} {', '.join(p.get('domains') or [p.get('subdomain', '')])}")
        return
    if a.sub == "create":
        p = api(acc, "POST", base, body={"name": a.project, "production_branch": a.branch})
        print(f"created: https://{p.get('subdomain')}")
        return
    info = pages_project(acc, a.project)
    if not info:
        die(f"no Pages project '{a.project}' in this account (see: cfm pages list)")
    path = f"{base}/{a.project}"
    current = (info.get("canonical_deployment") or {}).get("id")
    if a.sub == "info":
        print(f"project: {info['name']}\nsubdomain: {info.get('subdomain')}\n"
              f"production branch: {info.get('production_branch')}\ndomains: {', '.join(info.get('domains') or [])}\n"
              f"source: {(info.get('source') or {}).get('type', 'direct upload')}\nlive deployment: {current}")
    elif a.sub == "deployments":
        for d in pages_all(acc, f"{path}/deployments")[:a.limit]:
            branch = ((d.get("deployment_trigger") or {}).get("metadata") or {}).get("branch", "")
            print(f"{'*' if d['id'] == current else ' '} {d['id'][:8]}  {d['created_on'][:19]}  "
                  f"{d.get('environment', ''):10} {branch:12} {(d.get('latest_stage') or {}).get('status', '')}  {d.get('url')}")
    elif a.sub == "rollback":
        deps = pages_all(acc, f"{path}/deployments", {"env": "production"})
        good = [d["id"] for d in deps if (d.get("latest_stage") or {}).get("name") == "deploy"
                and d["latest_stage"].get("status") == "success"]
        if a.id:
            target = next((i for i in good if i.startswith(a.id)), None)
        else:
            older = good[good.index(current) + 1:] if current in good else []
            target = older[0] if older else None
        if not target:
            die("no earlier successful production deployment to roll back to (see: cfm pages deployments <project>)")
        confirm(f"roll '{a.project}' back to deployment {target[:8]}?", a.project, a.yes)
        api(acc, "POST", f"{path}/deployments/{target}/rollback")
        print(f"rolled back to {target[:8]}")
    elif a.sub == "delete":
        confirm(f"delete Pages project '{a.project}' and ALL its deployments?", a.project, a.yes)
        api(acc, "DELETE", path)
        print("deleted")
    elif a.sub == "domains":
        for d in api(acc, "GET", f"{path}/domains") or []:
            print(f"{d['name']:40} {d.get('status')}")
    elif a.sub == "domain-add":
        pages_domain_add(acc, info, a.hostname.strip().lower().rstrip("."))
    elif a.sub == "domain-remove":
        confirm(f"detach '{a.hostname}' from '{a.project}'?", a.hostname, a.yes)
        api(acc, "DELETE", f"{path}/domains/{a.hostname}")
        print("detached (its DNS record was left in place)")


# ---------- secrets ----------

def read_kv_file(path):
    text = Path(path).read_text(encoding="utf-8")
    if str(path).lower().endswith(".json"):
        return {str(k): v if isinstance(v, str) else json.dumps(v) for k, v in json.loads(text).items()}
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        out[k.strip()] = v
    return out


def cmd_secret(a):
    _, acc = get_account(a.account)
    base = f"/accounts/{aid(acc)}/workers/scripts/{a.worker}/secrets"
    if a.sub == "put":
        value = sys.stdin.read().rstrip("\r\n") if a.stdin else getpass.getpass(f"value for {a.key} (input hidden): ")
        _secrets.append(value)
        api(acc, "PUT", base, body={"name": a.key, "text": value, "type": "secret_text"})
        print("secret set")
    elif a.sub == "bulk":
        pairs = read_kv_file(a.file)
        _secrets.extend(pairs.values())
        for k, v in pairs.items():
            api(acc, "PUT", base, body={"name": k, "text": v, "type": "secret_text"})
            print(f"set {k}")
    elif a.sub == "list":
        for s in api(acc, "GET", base):
            print(s["name"])
    elif a.sub == "delete":
        api(acc, "DELETE", f"{base}/{a.key}")
        print("deleted")


# ---------- KV ----------

def kv_keys(acc, base, ns, prefix=None):
    names, cursor = [], None
    while True:
        q = {"limit": 1000, **({"prefix": prefix} if prefix else {}), **({"cursor": cursor} if cursor else {})}
        j = api(acc, "GET", f"{base}/{ns}/keys", query=q, full=True)
        names += [k["name"] for k in j.get("result") or []]
        cursor = (j.get("result_info") or {}).get("cursor")
        if not cursor:
            return names


def cmd_kv(a):
    _, acc = get_account(a.account)
    base = f"/accounts/{aid(acc)}/storage/kv/namespaces"
    q = lambda k: urllib.parse.quote(k, safe="")
    if a.sub == "list":
        for n in api_all(acc, base):
            print(f"{n['id']}  {n['title']}")
    elif a.sub == "create":
        print(api(acc, "POST", base, body={"title": a.title})["id"])
    elif a.sub == "delete-ns":
        confirm(f"delete KV namespace {a.ns} and ALL its keys?", a.ns, a.yes)
        api(acc, "DELETE", f"{base}/{a.ns}")
        print("deleted")
    elif a.sub == "keys":
        print("\n".join(kv_keys(acc, base, a.ns, a.prefix)))
    elif a.sub == "get":
        sys.stdout.buffer.write(api(acc, "GET", f"{base}/{a.ns}/values/{q(a.key)}", raw=True))
    elif a.sub == "put":
        val = sys.stdin.buffer.read() if a.stdin else (Path(a.file).read_bytes() if a.file else a.value.encode("utf-8"))
        api(acc, "PUT", f"{base}/{a.ns}/values/{q(a.key)}", data=val, ctype="application/octet-stream",
            query={"expiration_ttl": a.ttl} if a.ttl else None)
        print("stored")
    elif a.sub == "delete":
        api(acc, "DELETE", f"{base}/{a.ns}/values/{q(a.key)}")
        print("deleted")
    elif a.sub == "bulk-put":
        data = json.loads(Path(a.file).read_text(encoding="utf-8"))
        items = data if isinstance(data, list) else [{"key": k, "value": v if isinstance(v, str) else json.dumps(v)}
                                                     for k, v in data.items()]
        for i in range(0, len(items), 10000):
            api(acc, "PUT", f"{base}/{a.ns}/bulk", body=items[i:i + 10000])
        print(f"stored {len(items)} key(s)")
    elif a.sub == "bulk-delete":
        keys = json.loads(Path(a.file).read_text(encoding="utf-8"))
        confirm(f"delete {len(keys)} key(s) from {a.ns}?", a.ns, a.yes)
        for i in range(0, len(keys), 10000):
            api(acc, "DELETE", f"{base}/{a.ns}/bulk", body=keys[i:i + 10000])
        print(f"deleted {len(keys)} key(s)")


# ---------- D1 ----------

def d1_find(acc, ref):
    for d in api_all(acc, f"/accounts/{aid(acc)}/d1/database"):
        if ref in (d["uuid"], d["name"]):
            return d["uuid"]
    raise CfError(f"no D1 database named or with id {ref!r} (see: cfm d1 list)")


def cmd_d1(a):
    _, acc = get_account(a.account)
    base = f"/accounts/{aid(acc)}/d1/database"
    if a.sub == "list":
        for d in api_all(acc, base):
            print(f"{d['uuid']}  {d['name']}")
    elif a.sub == "create":
        body = {"name": a.name}
        if a.location:
            body["primary_location_hint"] = a.location
        print(api(acc, "POST", base, body=body)["uuid"])
    elif a.sub == "info":
        d = api(acc, "GET", f"{base}/{d1_find(acc, a.db)}")
        print(json.dumps({k: d.get(k) for k in ("uuid", "name", "version", "num_tables", "file_size", "created_at")}, indent=2))
    elif a.sub == "delete":
        confirm(f"delete D1 database '{a.db}' and ALL its data?", a.db, a.yes)
        api(acc, "DELETE", f"{base}/{d1_find(acc, a.db)}")
        print("deleted")
    elif a.sub == "query":
        sql = Path(a.file).read_text(encoding="utf-8") if a.file else a.sql
        if not sql or not sql.strip():
            die("give SQL as an argument or with --file")
        res = api(acc, "POST", f"{base}/{d1_find(acc, a.db)}/query", body={"sql": sql})
        for i, r in enumerate(res or [], 1):
            rows = r.get("results") or []
            meta = r.get("meta") or {}
            print(f"[{i}] ok={r.get('success')} rows={len(rows)} changes={meta.get('changes')}")
            for row in rows[:a.max_rows]:
                print("   " + json.dumps(row, ensure_ascii=False))


# ---------- R2: buckets/objects via REST, big uploads via S3 multipart ----------

def r2_creds(acc):
    r2 = acc.get("r2")
    if not r2:
        die("no R2 credentials for this account; run 'cfm accounts r2 <alias>'")
    return r2["key"], r2["secret"]


def _hm(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def sigv4_key(secret, day, region="auto", service="s3"):
    return _hm(_hm(_hm(_hm(("AWS4" + secret).encode(), day), region), service), "aws4_request")


def r2_s3(method, acc, path, query, payload=b"", extra=None, retries=4):
    access, secret = r2_creds(acc)
    host = f"{aid(acc)}.r2.cloudflarestorage.com"
    now = datetime.now(timezone.utc)
    amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    phash = hashlib.sha256(payload).hexdigest()
    uri = urllib.parse.quote(path, safe="/-_.~")
    qs = "&".join(f"{urllib.parse.quote(str(k), safe='-_.~')}={urllib.parse.quote(str(v), safe='-_.~')}"
                  for k, v in sorted((query or {}).items()))
    hdrs = {k.lower(): v for k, v in (extra or {}).items()}
    hdrs.update({"host": host, "x-amz-content-sha256": phash, "x-amz-date": amz})
    names = sorted(hdrs)
    canon = "\n".join([method, uri, qs, "".join(f"{h}:{hdrs[h]}\n" for h in names), ";".join(names), phash])
    scope = f"{day}/auto/s3/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
    sig = hmac.new(sigv4_key(secret, day), sts.encode(), hashlib.sha256).hexdigest()
    send = dict(extra or {})
    send.update({"Host": host, "X-Amz-Content-Sha256": phash, "X-Amz-Date": amz,
                 "Authorization": f"AWS4-HMAC-SHA256 Credential={access}/{scope}, "
                                  f"SignedHeaders={';'.join(names)}, Signature={sig}"})
    url = f"https://{host}{uri}" + (f"?{qs}" if qs else "")
    last = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, data=payload if method != "GET" else None,
                                         headers=send, method=method)
            with urllib.request.urlopen(req, timeout=180) as r:
                return dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            body = e.read()
            if e.code < 500:
                raise CfError(f"R2 {method} {path}: HTTP {e.code} {body.decode('utf-8', 'replace')[:500]}")
            last = f"R2 {method} {path}: HTTP {e.code}"
        except (urllib.error.URLError, TimeoutError) as e:
            last = f"R2 {method} {path}: {e}"
        if attempt < retries:
            time.sleep(2 ** attempt)
    raise CfError(last)


_NS = "{http://s3.amazonaws.com/doc/2006-03-01/}"


def _xml(elem, tag):
    f = elem.find(_NS + tag)
    if f is None:
        f = elem.find(tag)
    return f.text if f is not None else None


def _mpu_state(bucket, key):
    d = store_dir() / "m"
    d.mkdir(exist_ok=True)
    return d / (hashlib.sha256(f"{bucket}/{key}".encode()).hexdigest()[:24] + ".json")


def _list_parts(acc, bucket, key, upload_id):
    parts, marker = {}, None
    while True:
        q = {"uploadId": upload_id, "max-parts": "1000"}
        if marker:
            q["part-number-marker"] = marker
        _, body = r2_s3("GET", acc, f"/{bucket}/{key}", q)
        root = ET.fromstring(body)
        for p in root.findall(f".//{_NS}Part") or root.findall(".//Part"):
            parts[int(_xml(p, "PartNumber"))] = _xml(p, "ETag")
        if (_xml(root, "IsTruncated") or "false").lower() != "true":
            return parts
        marker = _xml(root, "NextPartNumberMarker")


def r2_upload(acc, a):
    src = Path(a.file)
    if not src.is_file():
        die(f"not a file: {src}")
    key = a.key or src.name
    size = src.stat().st_size
    part_size = a.part_size * 1024 * 1024
    total = max(1, (size + part_size - 1) // part_size)
    if total > 10000:
        die("more than 10,000 parts; raise --part-size")
    sp = _mpu_state(a.bucket, key)
    state = json.loads(sp.read_text()) if sp.is_file() else None
    if state and state.get("size") != size:
        state = None
    if state:
        upload_id = state["upload_id"]
        done = _list_parts(acc, a.bucket, key, upload_id)
        print(f"resuming upload {upload_id} ({len(done)}/{total} parts already there)")
    else:
        _, body = r2_s3("POST", acc, f"/{a.bucket}/{key}", {"uploads": ""})
        upload_id = _xml(ET.fromstring(body), "UploadId")
        sp.write_text(json.dumps({"upload_id": upload_id, "size": size}))
        done = {}
        print(f"started upload {upload_id}: {size:,} bytes in {total} part(s)")

    def one(n):
        off = (n - 1) * part_size
        with open(src, "rb") as f:
            f.seek(off)
            chunk = f.read(min(part_size, size - off))
        h, _ = r2_s3("PUT", acc, f"/{a.bucket}/{key}", {"partNumber": str(n), "uploadId": upload_id}, payload=chunk)
        return n, len(chunk), h.get("ETag") or h.get("Etag")

    todo = [n for n in range(1, total + 1) if n not in done]
    with ThreadPoolExecutor(max_workers=a.threads) as pool:
        for fut in as_completed([pool.submit(one, n) for n in todo]):
            n, ln, etag = fut.result()
            done[n] = etag
            print(f"  part {n}/{total}: {ln:,} bytes")
    xml = "".join(f"<Part><PartNumber>{n}</PartNumber><ETag>{done[n]}</ETag></Part>" for n in sorted(done))
    r2_s3("POST", acc, f"/{a.bucket}/{key}", {"uploadId": upload_id},
          payload=f'<?xml version="1.0" encoding="UTF-8"?><CompleteMultipartUpload>{xml}</CompleteMultipartUpload>'.encode())
    sp.unlink(missing_ok=True)
    print(f"done: {a.bucket}/{key}")


def r2_public(acc, bucket, enabled=True):
    res = api(acc, "PUT", f"/accounts/{aid(acc)}/r2/buckets/{bucket}/domains/managed", body={"enabled": enabled}) or {}
    domain = res.get("domain")
    print(f"public URL: https://{domain}/" if enabled and domain else f"public access {'enabled' if enabled else 'disabled'}")


def cmd_r2(a):
    _, acc = get_account(a.account)
    base = f"/accounts/{aid(acc)}/r2/buckets"
    obj = lambda bucket, key: f"{base}/{bucket}/objects/{urllib.parse.quote(key, safe='/')}"
    if a.sub == "list":
        for b in api(acc, "GET", base)["buckets"]:
            print(b["name"])
    elif a.sub == "create":
        api(acc, "POST", base, body={"name": a.name})
        print("created")
        if a.public:
            r2_public(acc, a.name)
    elif a.sub == "public":
        r2_public(acc, a.bucket, not a.disable)
    elif a.sub == "delete":
        confirm(f"delete R2 bucket '{a.name}'?", a.name, a.yes)
        api(acc, "DELETE", f"{base}/{a.name}")
        print("deleted")
    elif a.sub == "ls":
        cursor, n = None, 0
        while True:
            q = {"per_page": 1000, **({"prefix": a.prefix} if a.prefix else {}), **({"cursor": cursor} if cursor else {})}
            j = api(acc, "GET", f"{base}/{a.bucket}/objects", query=q, full=True)
            res = j.get("result")
            for o in (res if isinstance(res, list) else (res or {}).get("objects", [])):
                n += 1
                print(f"{o.get('key'):50} {o.get('size', 0):>12,}  {str(o.get('last_modified') or o.get('uploaded') or '')[:19]}")
            cursor = (j.get("result_info") or {}).get("cursor")
            if not cursor:
                break
        print(f"{n} object(s)")
    elif a.sub == "get":
        data = api(acc, "GET", obj(a.bucket, a.key), raw=True)
        if a.output:
            Path(a.output).write_bytes(data)
            print(f"wrote {len(data):,} bytes to {a.output}")
        else:
            sys.stdout.buffer.write(data)
    elif a.sub == "put":
        src = Path(a.path)
        if not src.exists():
            die(f"not found: {src}")
        prefix = (a.prefix or "").strip("/")
        files = [(f"{prefix}/{p.relative_to(src).as_posix()}" if prefix else p.relative_to(src).as_posix(), p)
                 for p in sorted(src.rglob("*")) if p.is_file()] if src.is_dir() else \
                [(a.key or (f"{prefix}/{src.name}" if prefix else src.name), src)]
        for key, p in files:
            if p.stat().st_size > 300 * 1024 * 1024:
                die(f"{p} is over 300 MB; use 'cfm r2 upload' (multipart) for it")
            api(acc, "PUT", obj(a.bucket, key), data=p.read_bytes(),
                ctype=mimetypes.guess_type(p.name)[0] or "application/octet-stream", raw=True)
            print(f"  put {key}  ({p.stat().st_size:,} bytes)")
    elif a.sub == "rm":
        api(acc, "DELETE", obj(a.bucket, a.key), raw=True)
        print("deleted")
    elif a.sub == "upload":
        r2_upload(acc, a)
    elif a.sub == "abort":
        sp = _mpu_state(a.bucket, a.key)
        upload_id = a.upload_id or (json.loads(sp.read_text())["upload_id"] if sp.is_file() else None)
        if not upload_id:
            die("no --upload-id given and no saved state for this key")
        r2_s3("DELETE", acc, f"/{a.bucket}/{a.key}", {"uploadId": upload_id})
        sp.unlink(missing_ok=True)
        print("aborted")


# ---------- DNS / routes / custom domains ----------

def find_zone(acc, hostname):
    return lookup_zone(acc, hostname) or die(f"no zone in this account matches '{hostname}'")


def lookup_zone(acc, hostname):
    parts = hostname.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])
        z = api(acc, "GET", "/zones", query={"name": cand, "account.id": aid(acc)})
        if z:
            return z[0]["id"], cand
    return None


def cmd_dns(a):
    _, acc = get_account(a.account)
    if a.sub == "zones":
        for z in api_all(acc, "/zones", {"account.id": aid(acc)}, per_page=50):
            print(f"{z['id']}  {z['name']}  {z['status']}")
        return
    if a.sub == "add-zone":
        name = a.domain.strip().lower().rstrip(".")
        found = api(acc, "GET", "/zones", query={"name": name, "account.id": aid(acc)})
        z = found[0] if found else api(acc, "POST", "/zones", body={
            "name": name, "account": {"id": aid(acc)}, "type": "full"})
        print(f"{'already exists' if found else 'created'}: {z['id']}  {z['name']}  {z['status']}")
        for ns in z.get("name_servers") or []:
            print(f"nameserver: {ns}")
        return
    zid, _zone = find_zone(acc, a.zone)
    base = f"/zones/{zid}/dns_records"
    if a.sub == "list":
        for r in api_all(acc, base, per_page=500):
            print(f"{r['id']}  {r['type']:6} {r['name']:40} {r['content']}  proxied={r.get('proxied')}")
    elif a.sub == "add":
        rec = {"type": a.type, "name": a.name, "content": a.content, "proxied": a.proxied,
               "ttl": 1, "comment": a.comment or ""}
        existing = api(acc, "GET", base, query={"name": a.name, "type": a.type})
        if existing:
            if existing[0]["content"] == a.content and existing[0].get("proxied") == a.proxied:
                print("already exists, unchanged")
                return
            if not a.update:
                die(f"{a.name} already points to {existing[0]['content']}; "
                    "refusing to overwrite (pass --update to change this exact record)")
            api(acc, "PUT", f"{base}/{existing[0]['id']}", body=rec)
            print("updated")
            return
        api(acc, "POST", base, body=rec)
        print("created")
    elif a.sub == "purge":
        body = {"files": a.url} if a.url else {"purge_everything": True}
        api(acc, "POST", f"/zones/{zid}/purge_cache", body=body)
        print("purged")
    elif a.sub == "delete":
        found = [r for r in api_all(acc, base, per_page=500) if a.id_or_name in (r["id"], r["name"])]
        if len(found) != 1:
            die(f"{len(found)} records match '{a.id_or_name}'; use the record id")
        api(acc, "DELETE", f"{base}/{found[0]['id']}")
        print("deleted")


def cmd_domain(a):
    _, acc = get_account(a.account)
    zid, _ = find_zone(acc, a.hostname)
    api(acc, "PUT", f"/accounts/{aid(acc)}/workers/domains",
        body={"hostname": a.hostname, "service": a.worker, "zone_id": zid, "environment": "production"})
    print(f"{a.hostname} -> worker '{a.worker}'")


def cmd_domains(a):
    _, acc = get_account(a.account)
    base = f"/accounts/{aid(acc)}/workers/domains"
    items = api(acc, "GET", base) or []
    if a.sub == "list":
        for d in items:
            print(f"{d['hostname']:40} -> {d['service']}  ({d.get('environment')})")
    elif a.sub == "remove":
        hit = next((d for d in items if d["hostname"] == a.hostname), None)
        if not hit:
            die(f"no custom domain {a.hostname!r} in this account")
        api(acc, "DELETE", f"{base}/{hit['id']}")
        print("removed")


def cmd_routes(a):
    _, acc = get_account(a.account)
    zid, _ = find_zone(acc, a.zone)
    base = f"/zones/{zid}/workers/routes"
    if a.sub == "list":
        for r in api(acc, "GET", base) or []:
            print(f"{r['id']}  {r['pattern']:40} -> {r.get('script')}")
    elif a.sub == "add":
        api(acc, "POST", base, body={"pattern": a.pattern, "script": a.worker})
        print("added")
    elif a.sub == "delete":
        hit = next((r for r in api(acc, "GET", base) or [] if a.id_or_pattern in (r["id"], r["pattern"])), None)
        if not hit:
            die(f"no route {a.id_or_pattern!r} in this zone")
        api(acc, "DELETE", f"{base}/{hit['id']}")
        print("deleted")


# ---------- Single Redirects (zone dynamic redirect phase) ----------

REDIRECT_PHASE = "http_request_dynamic_redirect"
MEDIA_PREFIXES = ("live", "movie", "movies", "vod", "series")


def redirect_entrypoint(acc, zid):
    path = f"/zones/{zid}/rulesets/phases/{REDIRECT_PHASE}/entrypoint"
    try:
        return api(acc, "GET", path)
    except CfError as e:
        if "HTTP 404" in str(e):
            return None
        raise


def media_redirect_rule(hostname, origin, status=302):
    host = hostname.strip().lower().rstrip(".")
    parsed = urllib.parse.urlsplit(origin.strip())
    if not host or not re.fullmatch(r"[a-z0-9.-]+", host):
        raise CfError("hostname must be a DNS hostname")
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        raise CfError("origin must be an http:// or https:// URL without credentials")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise CfError("origin must be a base URL without a path, query, or fragment")
    try:
        port = parsed.port
    except ValueError as e:
        raise CfError(f"invalid origin port: {e}") from e
    authority = parsed.hostname.lower()
    if ":" in authority:
        authority = f"[{authority}]"
    base = f"{parsed.scheme}://{authority}" + (f":{port}" if port else "")
    path_match = " or ".join(
        f'starts_with(http.request.uri.path, "/{prefix}/")' for prefix in MEDIA_PREFIXES
    )
    return {
        "ref": "cfm_media_" + host.replace(".", "_"),
        "description": f"cfm media redirect for {host}",
        "expression": f'(http.host eq "{host}" and ({path_match}))',
        "action": "redirect",
        "action_parameters": {
            "from_value": {
                "target_url": {"expression": f"concat({json.dumps(base)}, http.request.uri.path)"},
                "status_code": status,
                "preserve_query_string": True,
            }
        },
        "enabled": True,
    }


def host_redirect_rule(source, target, status=301):
    source, target = (h.strip().lower().rstrip(".") for h in (source, target))
    if not all(h and re.fullmatch(r"[a-z0-9.-]+", h) for h in (source, target)) or source == target:
        raise CfError("give two different DNS hostnames")
    return {
        "ref": "cfm_host_" + source.replace(".", "_"),
        "description": f"cfm redirect {source} to {target}",
        "expression": f'(http.host eq "{source}")',
        "action": "redirect",
        "action_parameters": {
            "from_value": {
                "target_url": {"expression": f"concat({json.dumps('https://' + target)}, http.request.uri.path)"},
                "status_code": status,
                "preserve_query_string": True,
            }
        },
        "enabled": True,
    }


def cmd_redirects(a):
    _, acc = get_account(a.account)
    zid, zone = find_zone(acc, a.zone)
    entry = redirect_entrypoint(acc, zid)
    if a.sub == "list":
        for r in (entry or {}).get("rules", []):
            print(f"{r['id']}  {r.get('ref', ''):40} enabled={r.get('enabled', True)}  {r.get('description', '')}")
        return

    host = a.hostname.strip().lower().rstrip(".")
    if host != zone and not host.endswith("." + zone):
        die(f"hostname '{host}' is outside zone '{zone}'")
    if a.sub == "host-set":
        rule = host_redirect_rule(host, a.target, a.status)
    else:
        rule = media_redirect_rule(host, a.origin, a.status)
    existing = next((r for r in (entry or {}).get("rules", []) if r.get("ref") == rule["ref"]), None)
    if existing and all(existing.get(k) == rule[k] for k in ("expression", "action", "action_parameters", "enabled")):
        print("already exists, unchanged")
        return
    operation = "update" if existing else "create"
    if a.dry_run:
        print(json.dumps({"operation": operation, "zone": zone, "hostname": host, "rule": rule}, indent=2))
        print("(dry run; nothing sent)")
        return
    if entry:
        base_path = f"/zones/{zid}/rulesets/{entry['id']}/rules"
        if existing:
            api(acc, "PATCH", f"{base_path}/{existing['id']}", body=rule)
        else:
            api(acc, "POST", base_path, body=rule)
    else:
        api(acc, "POST", f"/zones/{zid}/rulesets", body={
            "name": "Redirect rules ruleset", "kind": "zone", "phase": REDIRECT_PHASE, "rules": [rule],
        })
    print(f"{operation}d redirect for {host}")


# ---------- tail (live logs over a websocket) ----------

def ws_send(sock, opcode, data=b""):
    mask = os.urandom(4)
    sock.sendall(bytes([0x80 | opcode, 0x80 | len(data)]) + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))


def ws_messages(sock, rest=b"", deadline=None):
    """Yield complete text messages; answers pings; ends on close or when the deadline passes."""
    buf = rest

    def need(n):
        nonlocal buf
        while len(buf) < n:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                if deadline and time.time() > deadline:
                    raise EOFError
                continue
            if not chunk:
                raise EOFError
            buf += chunk
        out, buf = buf[:n], buf[n:]
        return out

    msg = b""
    try:
        while True:
            b1, b2 = need(2)
            fin, op, ln = b1 >> 7, b1 & 0x0F, b2 & 0x7F
            if ln == 126:
                ln = int.from_bytes(need(2), "big")
            elif ln == 127:
                ln = int.from_bytes(need(8), "big")
            mask = need(4) if b2 >> 7 else b""
            data = need(ln)
            if mask:
                data = bytes(x ^ mask[i % 4] for i, x in enumerate(data))
            if op == 8:
                return
            if op == 9:
                ws_send(sock, 10, data[:125])
            elif op in (0, 1, 2):
                msg += data
                if fin:
                    yield msg.decode("utf-8", "replace")
                    msg = b""
    except EOFError:
        return


def ws_connect(url, protocol):
    u = urllib.parse.urlparse(url)
    sock = ssl.create_default_context().wrap_socket(
        socket.create_connection((u.hostname, u.port or 443), timeout=30), server_hostname=u.hostname)
    key = base64.b64encode(os.urandom(16)).decode()
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {u.hostname}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
                  f"Sec-WebSocket-Protocol: {protocol}\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise CfError("websocket closed during the handshake")
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    status = head.split(b"\r\n")[0].decode("latin-1")
    if " 101 " not in status + " ":
        raise CfError(f"websocket upgrade refused: {status}")
    sock.settimeout(1.0)
    return sock, rest


def format_tail_event(ev):
    ts = datetime.fromtimestamp((ev.get("eventTimestamp") or 0) / 1000, timezone.utc).strftime("%H:%M:%S")
    e = ev.get("event") or {}
    req = e.get("request") or {}
    head = f"{ev.get('outcome', '?')}" if not req else f"{req.get('method', '')} {req.get('url', '')} -> {(e.get('response') or {}).get('status', ev.get('outcome'))}"
    lines = [f"[{ts}] {head}"]
    for lg in ev.get("logs") or []:
        lines.append(f"    {lg.get('level', 'log')}: " + " ".join(str(m) for m in lg.get("message") or []))
    for ex in ev.get("exceptions") or []:
        lines.append(f"    EXCEPTION {ex.get('name')}: {ex.get('message')}")
    return "\n".join(lines)


def cmd_tail(a):
    _, acc = get_account(a.account)
    base = f"/accounts/{aid(acc)}/workers/scripts/{a.worker}/tails"
    t = api(acc, "POST", base, body={})
    sock, rest = ws_connect(t["url"], "trace-v1")
    print(f"tailing {a.worker} (Ctrl-C to stop)", file=sys.stderr)
    deadline = time.time() + a.seconds if a.seconds else None
    try:
        for raw in ws_messages(sock, rest, deadline):
            try:
                ev = json.loads(raw)
            except ValueError:
                continue
            print(json.dumps(ev) if a.json else format_tail_event(ev), flush=True)
            if deadline and time.time() > deadline:
                break
    except KeyboardInterrupt:
        pass
    finally:
        try:
            sock.close()
            api(acc, "DELETE", f"{base}/{t['id']}")
        except (CfError, OSError):
            pass


# ---------- self management ----------

def cmd_uninstall(a):
    if input("remove cfm, its saved accounts and its PATH entry? type 'yes': ").strip() != "yes":
        die("cancelled")
    store = store_dir()
    ps = (f"Start-Sleep 2; Remove-Item -LiteralPath '{store}' -Recurse -Force -ErrorAction SilentlyContinue; "
          f"$p=[Environment]::GetEnvironmentVariable('Path','User') -split ';' | Where-Object {{ $_ -and $_ -ne '{HERE}' }}; "
          f"[Environment]::SetEnvironmentVariable('Path',($p -join ';'),'User'); "
          f"Remove-Item -LiteralPath '{HERE}' -Recurse -Force -ErrorAction SilentlyContinue")
    subprocess.Popen(["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps],
                     creationflags=0x00000008 | 0x00000200, close_fds=True)
    print("uninstalling...")


# ---------- parser ----------

def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-a", "--account", default=argparse.SUPPRESS, help="account alias (default: current default, or $CFM_ACCOUNT)")
    yes = argparse.ArgumentParser(add_help=False)
    yes.add_argument("-y", "--yes", action="store_true", help="skip the confirmation prompt")
    p = argparse.ArgumentParser(prog="cfm", description="Multi-account Cloudflare CLI")
    p.add_argument("--version", action="version", version="cfm " + VERSION)
    p.add_argument("-a", "--account", dest="account_global", default=None, help="account alias (default: current default, or $CFM_ACCOUNT)")
    sp = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, **kw):
        s = sp.add_parser(name, parents=[common], **kw)
        s.set_defaults(fn=fn)
        return s

    def sub(parser):
        return parser.add_subparsers(dest="sub", required=True)

    def leaf(ss, name, **kw):
        return ss.add_parser(name, parents=[yes], **kw)

    s = add("accounts", cmd_accounts, help="manage saved accounts")
    ss = sub(s)
    x = ss.add_parser("add"); x.add_argument("alias"); x.add_argument("--account-id"); x.add_argument("--force", action="store_true")
    x.add_argument("--token-stdin", action="store_true", help="read the token from stdin (e.g. `cfm accounts add x --account-id ID --token-stdin < token.txt`)")
    x = ss.add_parser("mint", help="create a full-access API token from a Global API Key and save it")
    x.add_argument("alias"); x.add_argument("--account-id", help="needed only if the login has several accounts")
    x.add_argument("--email", help="Cloudflare login email")
    g = x.add_mutually_exclusive_group()
    g.add_argument("--key-file", help="file with the email on line 1 and the Global API Key on line 2")
    g.add_argument("--key-stdin", action="store_true", help="read the same two lines from stdin")
    x.add_argument("--token-name", default="cfm-full-access"); x.add_argument("--expires-days", type=int, help="expire the token after N days")
    x.add_argument("--force", action="store_true", help="overwrite an existing alias"); x.add_argument("--dry-run", action="store_true")
    ss.add_parser("list")
    x = ss.add_parser("use"); x.add_argument("alias")
    x = ss.add_parser("remove"); x.add_argument("alias")
    x = ss.add_parser("check"); x.add_argument("alias", nargs="?")
    x = ss.add_parser("r2", help="save R2 S3 credentials (needed only for multipart upload)"); x.add_argument("alias")

    add("whoami", cmd_whoami, help="verify the current account and token")

    s = add("workers", cmd_workers, help="list, inspect, roll back or delete workers")
    ss = sub(s)
    ss.add_parser("list")
    x = ss.add_parser("info"); x.add_argument("name")
    x = ss.add_parser("deployments"); x.add_argument("name")
    x = leaf(ss, "rollback"); x.add_argument("name"); x.add_argument("--version", help="version id (prefix ok); default: the previous one")
    x = leaf(ss, "delete"); x.add_argument("name")

    s = add("deploy", cmd_deploy, help="deploy a worker from wrangler.toml")
    s.add_argument("-c", "--config", default="wrangler.toml")
    s.add_argument("--name"); s.add_argument("--env"); s.add_argument("--dry-run", action="store_true")
    s.add_argument("--service-account", help="Firebase service-account JSON (default: *firebase-adminsdk*.json next to wrangler.toml)")
    s.add_argument("--no-assets", action="store_true"); s.add_argument("--no-subdomain", action="store_true")
    s.add_argument("--force-account", action="store_true", help="deploy even if wrangler.toml names a different account_id")

    s = add("pages", cmd_pages, help="Cloudflare Pages: projects, direct-upload deploys, rollback, domains")
    ss = sub(s)
    ss.add_parser("list", parents=[common])
    x = ss.add_parser("create", parents=[common]); x.add_argument("project"); x.add_argument("--branch", default="main", help="production branch")
    x = ss.add_parser("deploy", parents=[common], help="upload a folder of static files")
    x.add_argument("directory", nargs="?", help="default: pages_build_output_dir in the toml")
    x.add_argument("-p", "--project", help="default: name in the toml")
    x.add_argument("-c", "--config", help="wrangler.toml to read name/account_id from")
    x.add_argument("--branch", help="default: the production branch; any other name makes a preview")
    x.add_argument("-m", "--message"); x.add_argument("--create", action="store_true", help="create the project if missing")
    x.add_argument("--static-only", action="store_true", help="publish even though Pages Functions would be left out")
    x.add_argument("--dry-run", action="store_true")
    x.add_argument("--force-account", action="store_true", help="deploy even if the toml names a different account_id")
    x = ss.add_parser("info", parents=[common]); x.add_argument("project")
    x = ss.add_parser("deployments", parents=[common]); x.add_argument("project"); x.add_argument("--limit", type=int, default=10)
    x = leaf(ss, "rollback"); x.add_argument("project"); x.add_argument("--id", help="deployment id (prefix ok); default: the previous one")
    x = leaf(ss, "delete"); x.add_argument("project")
    x = ss.add_parser("domains", parents=[common]); x.add_argument("project")
    x = ss.add_parser("domain-add", parents=[common], help="attach a hostname and create its DNS record")
    x.add_argument("project"); x.add_argument("hostname")
    x = leaf(ss, "domain-remove"); x.add_argument("project"); x.add_argument("hostname")

    s = add("secret", cmd_secret, help="worker secrets")
    ss = sub(s)
    x = ss.add_parser("put"); x.add_argument("worker"); x.add_argument("key"); x.add_argument("--stdin", action="store_true", help="read the value from stdin")
    x = ss.add_parser("bulk"); x.add_argument("worker"); x.add_argument("file", help=".json or KEY=VALUE file")
    x = ss.add_parser("list"); x.add_argument("worker")
    x = ss.add_parser("delete"); x.add_argument("worker"); x.add_argument("key")

    s = add("kv", cmd_kv, help="KV namespaces and values")
    ss = sub(s)
    ss.add_parser("list")
    x = ss.add_parser("create"); x.add_argument("title")
    x = leaf(ss, "delete-ns"); x.add_argument("ns")
    x = ss.add_parser("keys"); x.add_argument("ns"); x.add_argument("--prefix")
    x = ss.add_parser("get"); x.add_argument("ns"); x.add_argument("key")
    x = ss.add_parser("put"); x.add_argument("ns"); x.add_argument("key"); x.add_argument("value", nargs="?", default=""); x.add_argument("--file"); x.add_argument("--stdin", action="store_true", help="read raw value bytes from standard input"); x.add_argument("--ttl", type=int, help="expire after N seconds")
    x = ss.add_parser("delete"); x.add_argument("ns"); x.add_argument("key")
    x = ss.add_parser("bulk-put"); x.add_argument("ns"); x.add_argument("file", help='JSON list of {"key","value"} or an object')
    x = leaf(ss, "bulk-delete"); x.add_argument("ns"); x.add_argument("file", help="JSON list of keys")

    s = add("d1", cmd_d1, help="D1 databases: list, create, info, delete, run SQL")
    ss = sub(s)
    ss.add_parser("list")
    x = ss.add_parser("create"); x.add_argument("name"); x.add_argument("--location", help="location hint: wnam enam weur eeur apac oc")
    x = ss.add_parser("info"); x.add_argument("db")
    x = leaf(ss, "delete"); x.add_argument("db")
    x = ss.add_parser("query"); x.add_argument("db", help="database name or id"); x.add_argument("sql", nargs="?", default="")
    x.add_argument("--file", help="run a .sql file (several statements ok)"); x.add_argument("--max-rows", type=int, default=20)

    s = add("r2", cmd_r2, help="R2 buckets, objects and multipart uploads")
    ss = sub(s)
    ss.add_parser("list")
    x = ss.add_parser("create"); x.add_argument("name"); x.add_argument("--public", action="store_true", help="also enable the r2.dev public URL")
    x = ss.add_parser("public"); x.add_argument("bucket"); x.add_argument("--disable", action="store_true")
    x = leaf(ss, "delete"); x.add_argument("name")
    x = ss.add_parser("ls"); x.add_argument("bucket"); x.add_argument("--prefix")
    x = ss.add_parser("get"); x.add_argument("bucket"); x.add_argument("key"); x.add_argument("-o", "--output")
    x = ss.add_parser("put"); x.add_argument("bucket"); x.add_argument("path", help="file or directory"); x.add_argument("--key"); x.add_argument("--prefix")
    x = ss.add_parser("rm"); x.add_argument("bucket"); x.add_argument("key")
    x = ss.add_parser("upload", help="resumable multipart upload for big files (needs 'accounts r2')"); x.add_argument("bucket"); x.add_argument("file"); x.add_argument("--key")
    x.add_argument("--part-size", type=int, default=64, help="MiB per part"); x.add_argument("--threads", type=int, default=4)
    x = ss.add_parser("abort"); x.add_argument("bucket"); x.add_argument("key"); x.add_argument("--upload-id")

    s = add("dns", cmd_dns, help="zones, DNS records and cache purge")
    ss = sub(s)
    ss.add_parser("zones")
    x = ss.add_parser("add-zone", help="add a domain to the account and print its nameservers"); x.add_argument("domain")
    x = ss.add_parser("list"); x.add_argument("zone")
    x = ss.add_parser("add"); x.add_argument("zone"); x.add_argument("name"); x.add_argument("content")
    x.add_argument("--type", default="A"); x.add_argument("--proxied", action="store_true"); x.add_argument("--comment")
    x.add_argument("--update", action="store_true", help="allow changing an existing record with the same name and type")
    x = ss.add_parser("delete"); x.add_argument("zone"); x.add_argument("id_or_name")
    x = ss.add_parser("purge"); x.add_argument("zone"); x.add_argument("--url", action="append", help="purge only this URL (repeatable); default: everything")

    s = add("domain", cmd_domain, help="attach a custom domain to a worker")
    s.add_argument("hostname"); s.add_argument("worker")

    s = add("domains", cmd_domains, help="list or remove worker custom domains")
    ss = sub(s)
    ss.add_parser("list")
    x = ss.add_parser("remove"); x.add_argument("hostname")

    s = add("routes", cmd_routes, help="worker routes on a zone")
    ss = sub(s)
    x = ss.add_parser("list"); x.add_argument("zone")
    x = ss.add_parser("add"); x.add_argument("zone"); x.add_argument("pattern"); x.add_argument("worker")
    x = ss.add_parser("delete"); x.add_argument("zone"); x.add_argument("id_or_pattern")

    s = add("redirects", cmd_redirects, help="list or set zone-level Redirect Rules")
    ss = sub(s)
    x = ss.add_parser("list"); x.add_argument("zone")
    x = ss.add_parser("media-set", help="create or update a media redirect without replacing other rules")
    x.add_argument("zone"); x.add_argument("hostname"); x.add_argument("origin")
    x.add_argument("--status", type=int, choices=(302, 307), default=302)
    x.add_argument("--dry-run", action="store_true")

    x = ss.add_parser("host-set", help="redirect one hostname to another, e.g. www to the root domain")
    x.add_argument("zone"); x.add_argument("hostname"); x.add_argument("target")
    x.add_argument("--status", type=int, choices=(301, 302, 307, 308), default=301)
    x.add_argument("--dry-run", action="store_true")

    s = add("tail", cmd_tail, help="stream a worker's live logs")
    s.add_argument("worker"); s.add_argument("--json", action="store_true"); s.add_argument("--seconds", type=int, help="stop after N seconds")

    add("self-uninstall", cmd_uninstall, help="remove cfm, saved accounts and PATH entry")
    return p


def main():
    a = build_parser().parse_args()
    if getattr(a, "account", None) is None:  # `cfm -a X cmd` and `cfm cmd -a X` both work
        a.account = a.account_global or os.environ.get("CFM_ACCOUNT")
    try:
        a.fn(a)
    except CfError as e:
        die(str(e))
    except KeyboardInterrupt:
        sys.exit(130)
    except OSError as e:
        die(f"{type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
