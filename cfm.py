#!/usr/bin/env python3
"""cfm - multi-account Cloudflare CLI. Stdlib only. Tokens are DPAPI-encrypted at rest."""
import argparse, ctypes, getpass, json, mimetypes, os, secrets, subprocess, sys, time, tomllib
import urllib.error, urllib.parse, urllib.request
from ctypes import wintypes
from pathlib import Path

API = "https://api.cloudflare.com/client/v4"
ENTROPY = b"cfm.store.v1"
HERE = Path(__file__).resolve().parent
_secrets = []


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
    args = (ctypes.byref(inb), None, ctypes.byref(ent), None, None, 0, ctypes.byref(out))
    if protect:
        ok = fn(*args)
    else:
        ok = fn(ctypes.byref(inb), None, ctypes.byref(ent), None, None, 0, ctypes.byref(out))
    if not ok:
        die("cannot decrypt the account store (different Windows user or machine?)")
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
    store_file().write_bytes(_dpapi(json.dumps(data).encode("utf-8"), True))


def get_account(alias):
    st = load_store()
    alias = alias or st.get("default")
    if not alias:
        die("no account selected; run 'cfm accounts add <alias>' or pass --account")
    acc = st["accounts"].get(alias)
    if not acc:
        die(f"unknown account '{alias}'; run 'cfm accounts list'")
    _secrets.append(acc["token"])
    return alias, acc


# ---------- Cloudflare API ----------

def api(acc, method, path, body=None, data=None, ctype=None, query=None, raw=False):
    url = API + path + ("?" + urllib.parse.urlencode(query) if query else "")
    headers = {"Authorization": "Bearer " + acc["token"], "User-Agent": "cfm/1"}
    payload = data
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        ctype = "application/json"
    if ctype:
        headers["Content-Type"] = ctype
    for attempt in range(3):
        req = urllib.request.Request(url, data=payload, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                content = r.read()
        except urllib.error.HTTPError as e:
            content = e.read()
            if e.code in (429, 500, 502, 503) and attempt < 2:
                time.sleep(2 * (attempt + 1))
                continue
            try:
                errs = json.loads(content).get("errors")
                raise CfError(f"{method} {path}: HTTP {e.code} {json.dumps(errs)}")
            except ValueError:
                raise CfError(f"{method} {path}: HTTP {e.code}")
        except urllib.error.URLError as e:
            raise CfError(f"{method} {path}: {e.reason}")
        if raw:
            return content
        j = json.loads(content)
        if not j.get("success", False):
            raise CfError(f"{method} {path}: {json.dumps(j.get('errors'))}")
        return j.get("result")
    raise CfError("request failed")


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


def cmd_accounts(a):
    st = load_store()
    if a.sub == "add":
        alias = a.alias
        if alias in st["accounts"] and not a.force:
            die(f"'{alias}' exists; use --force to overwrite")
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
            print(f"{'*' if alias == st['default'] else ' '} {alias:20} {acc['id']}")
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
    if a.sub == "list":
        for w in api(acc, "GET", f"/accounts/{aid(acc)}/workers/scripts"):
            print(w["id"])
    elif a.sub == "delete":
        if input(f"delete worker '{a.name}'? type the name to confirm: ").strip() != a.name:
            die("cancelled")
        api(acc, "DELETE", f"/accounts/{aid(acc)}/workers/scripts/{a.name}", query={"force": "true"})
        print("deleted")


def build_bindings(cfg):
    b = []
    for k, v in (cfg.get("vars") or {}).items():
        b.append({"type": "plain_text", "name": k, "text": v} if isinstance(v, str)
                 else {"type": "json", "name": k, "json": v})
    for kv in cfg.get("kv_namespaces") or []:
        b.append({"type": "kv_namespace", "name": kv["binding"], "namespace_id": kv["id"]})
    for r in cfg.get("r2_buckets") or []:
        b.append({"type": "r2_bucket", "name": r["binding"], "bucket_name": r["bucket_name"]})
    for d in cfg.get("d1_databases") or []:
        b.append({"type": "d1", "name": d["binding"], "id": d["database_id"]})
    for s in cfg.get("services") or []:
        b.append({"type": "service", "name": s["binding"], "service": s["service"],
                  "environment": s.get("environment", "production")})
    return b


def cmd_deploy(a):
    cfg_path = Path(a.config).resolve()
    if not cfg_path.exists():
        die(f"{cfg_path} not found")
    cfg = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    if a.env:
        cfg = {**cfg, **(cfg.get("env", {}).get(a.env) or {})}
    name = a.name or cfg.get("name")
    main = cfg.get("main")
    if not name or not main:
        die("wrangler.toml needs 'name' and 'main'")
    main_path = (cfg_path.parent / main).resolve()
    if not main_path.exists():
        die(f"{main_path} not found")
    if cfg.get("assets") or (cfg_path.parent / "public").is_dir() and cfg.get("site"):
        print("warning: static assets are not uploaded by cfm yet", file=sys.stderr)
    meta = {
        "main_module": main_path.name,
        "compatibility_date": cfg.get("compatibility_date", time.strftime("%Y-%m-%d")),
        "bindings": build_bindings(cfg),
        "keep_bindings": ["secret_text", "secret_key"],
    }
    if cfg.get("compatibility_flags"):
        meta["compatibility_flags"] = cfg["compatibility_flags"]
    if a.dry_run:
        print(json.dumps({"worker": name, "file": str(main_path), "metadata": meta}, indent=2))
        print("(dry run; nothing sent)")
        return
    alias, acc = get_account(a.account)
    print(f"deploying '{name}' to account '{alias}'")
    body, ctype = multipart([
        ("metadata", None, "application/json", json.dumps(meta)),
        (main_path.name, main_path.name, "application/javascript+module", main_path.read_bytes()),
    ])
    api(acc, "PUT", f"/accounts/{aid(acc)}/workers/scripts/{name}", data=body, ctype=ctype)
    api(acc, "POST", f"/accounts/{aid(acc)}/workers/scripts/{name}/subdomain", body={"enabled": True})
    crons = (cfg.get("triggers") or {}).get("crons")
    if crons is not None:
        api(acc, "PUT", f"/accounts/{aid(acc)}/workers/scripts/{name}/schedules",
            body=[{"cron": c} for c in crons])
    try:
        sub = api(acc, "GET", f"/accounts/{aid(acc)}/workers/subdomain")["subdomain"]
        print(f"live: https://{name}.{sub}.workers.dev")
    except (CfError, KeyError, TypeError):
        print("deployed")


def cmd_secret(a):
    _, acc = get_account(a.account)
    if a.sub == "put":
        value = getpass.getpass(f"value for {a.key} (input hidden): ")
        _secrets.append(value)
        api(acc, "PUT", f"/accounts/{aid(acc)}/workers/scripts/{a.worker}/secrets",
            body={"name": a.key, "text": value, "type": "secret_text"})
        print("secret set")
    elif a.sub == "list":
        for s in api(acc, "GET", f"/accounts/{aid(acc)}/workers/scripts/{a.worker}/secrets"):
            print(s["name"])
    elif a.sub == "delete":
        api(acc, "DELETE", f"/accounts/{aid(acc)}/workers/scripts/{a.worker}/secrets/{a.key}")
        print("deleted")


# ---------- KV / R2 ----------

def cmd_kv(a):
    _, acc = get_account(a.account)
    base = f"/accounts/{aid(acc)}/storage/kv/namespaces"
    if a.sub == "list":
        for n in api(acc, "GET", base, query={"per_page": 100}):
            print(f"{n['id']}  {n['title']}")
    elif a.sub == "create":
        print(api(acc, "POST", base, body={"title": a.title})["id"])
    elif a.sub == "keys":
        for k in api(acc, "GET", f"{base}/{a.ns}/keys", query={"limit": 1000}):
            print(k["name"])
    elif a.sub == "get":
        sys.stdout.buffer.write(api(acc, "GET", f"{base}/{a.ns}/values/{urllib.parse.quote(a.key, safe='')}", raw=True))
    elif a.sub == "put":
        val = Path(a.file).read_bytes() if a.file else a.value.encode("utf-8")
        api(acc, "PUT", f"{base}/{a.ns}/values/{urllib.parse.quote(a.key, safe='')}",
            data=val, ctype="application/octet-stream")
        print("stored")
    elif a.sub == "delete":
        api(acc, "DELETE", f"{base}/{a.ns}/values/{urllib.parse.quote(a.key, safe='')}")
        print("deleted")


def cmd_r2(a):
    _, acc = get_account(a.account)
    base = f"/accounts/{aid(acc)}/r2/buckets"
    if a.sub == "list":
        for b in api(acc, "GET", base)["buckets"]:
            print(b["name"])
    elif a.sub == "create":
        api(acc, "POST", base, body={"name": a.name})
        print("created")
    elif a.sub == "delete":
        api(acc, "DELETE", f"{base}/{a.name}")
        print("deleted")


# ---------- DNS / custom domains ----------

def find_zone(acc, hostname):
    parts = hostname.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])
        z = api(acc, "GET", "/zones", query={"name": cand, "account.id": aid(acc)})
        if z:
            return z[0]["id"], cand
    die(f"no zone in this account matches '{hostname}'")


def cmd_dns(a):
    _, acc = get_account(a.account)
    if a.sub == "zones":
        for z in api(acc, "GET", "/zones", query={"account.id": aid(acc), "per_page": 50}):
            print(f"{z['id']}  {z['name']}  {z['status']}")
        return
    zid, _zone = find_zone(acc, a.zone)
    base = f"/zones/{zid}/dns_records"
    if a.sub == "list":
        for r in api(acc, "GET", base, query={"per_page": 200}):
            print(f"{r['id']}  {r['type']:6} {r['name']:40} {r['content']}  proxied={r.get('proxied')}")
    elif a.sub == "add":
        existing = api(acc, "GET", base, query={"name": a.name, "type": a.type})
        if existing:
            if existing[0]["content"] == a.content:
                print("already exists, unchanged")
                return
            die(f"{a.name} already points to {existing[0]['content']}; refusing to overwrite (use dns delete first)")
        api(acc, "POST", base, body={"type": a.type, "name": a.name, "content": a.content,
                                      "proxied": a.proxied, "ttl": 1, "comment": a.comment or ""})
        print("created")
    elif a.sub == "delete":
        found = [r for r in api(acc, "GET", base, query={"per_page": 200}) if a.id_or_name in (r["id"], r["name"])]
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
    common.add_argument("-a", "--account", default=argparse.SUPPRESS, help="account alias (default: current default)")
    p = argparse.ArgumentParser(prog="cfm", description="Multi-account Cloudflare CLI", parents=[common])
    p.set_defaults(account=None)
    sp = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, **kw):
        s = sp.add_parser(name, parents=[common], **kw)
        s.set_defaults(fn=fn)
        return s

    def sub(parser, fn):
        return parser.add_subparsers(dest="sub", required=True)

    s = add("accounts", cmd_accounts, help="manage saved accounts")
    ss = sub(s, cmd_accounts)
    x = ss.add_parser("add"); x.add_argument("alias"); x.add_argument("--account-id"); x.add_argument("--force", action="store_true")
    ss.add_parser("list")
    x = ss.add_parser("use"); x.add_argument("alias")
    x = ss.add_parser("remove"); x.add_argument("alias")
    x = ss.add_parser("check"); x.add_argument("alias", nargs="?")

    add("whoami", cmd_whoami, help="verify the current account and token")

    s = add("workers", cmd_workers, help="list or delete workers")
    ss = sub(s, cmd_workers)
    ss.add_parser("list")
    x = ss.add_parser("delete"); x.add_argument("name")

    s = add("deploy", cmd_deploy, help="deploy a worker from wrangler.toml")
    s.add_argument("-c", "--config", default="wrangler.toml")
    s.add_argument("--name"); s.add_argument("--env"); s.add_argument("--dry-run", action="store_true")

    s = add("secret", cmd_secret, help="worker secrets")
    ss = sub(s, cmd_secret)
    x = ss.add_parser("put"); x.add_argument("worker"); x.add_argument("key")
    x = ss.add_parser("list"); x.add_argument("worker")
    x = ss.add_parser("delete"); x.add_argument("worker"); x.add_argument("key")

    s = add("kv", cmd_kv, help="KV namespaces and values")
    ss = sub(s, cmd_kv)
    ss.add_parser("list")
    x = ss.add_parser("create"); x.add_argument("title")
    x = ss.add_parser("keys"); x.add_argument("ns")
    x = ss.add_parser("get"); x.add_argument("ns"); x.add_argument("key")
    x = ss.add_parser("put"); x.add_argument("ns"); x.add_argument("key"); x.add_argument("value", nargs="?", default=""); x.add_argument("--file")
    x = ss.add_parser("delete"); x.add_argument("ns"); x.add_argument("key")

    s = add("r2", cmd_r2, help="R2 buckets")
    ss = sub(s, cmd_r2)
    ss.add_parser("list")
    x = ss.add_parser("create"); x.add_argument("name")
    x = ss.add_parser("delete"); x.add_argument("name")

    s = add("dns", cmd_dns, help="zones and DNS records")
    ss = sub(s, cmd_dns)
    ss.add_parser("zones")
    x = ss.add_parser("list"); x.add_argument("zone")
    x = ss.add_parser("add"); x.add_argument("zone"); x.add_argument("name"); x.add_argument("content")
    x.add_argument("--type", default="A"); x.add_argument("--proxied", action="store_true"); x.add_argument("--comment")
    x = ss.add_parser("delete"); x.add_argument("zone"); x.add_argument("id_or_name")

    s = add("domain", cmd_domain, help="attach a custom domain to a worker")
    s.add_argument("hostname"); s.add_argument("worker")

    add("self-uninstall", cmd_uninstall, help="remove cfm, saved accounts and PATH entry")
    return p


def main():
    a = build_parser().parse_args()
    try:
        a.fn(a)
    except CfError as e:
        die(str(e))
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
