#!/usr/bin/env python3
"""cfm - multi-account Cloudflare CLI. Stdlib only. Tokens are DPAPI-encrypted at rest."""
import argparse, base64, ctypes, getpass, hashlib, hmac, json, mimetypes, os, re, secrets, subprocess, sys, time, tomllib
import urllib.error, urllib.parse, urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from ctypes import wintypes
from datetime import datetime, timezone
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
    if acc.get("r2"):
        _secrets.extend(acc["r2"].values())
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
            with urllib.request.urlopen(req, timeout=120) as r:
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
        for m in _IMPORT.finditer(data.decode("utf-8", "replace")):
            spec = m.group(1) or m.group(2)
            if not spec.endswith((".js", ".mjs")):
                spec += ".js"
            queue.append((p.parent / spec).resolve())
    return modules


def collect_assets(assets_dir):
    out = {}
    for p in sorted(assets_dir.rglob("*")):
        if p.is_file():
            content = p.read_bytes()
            out["/" + p.relative_to(assets_dir).as_posix()] = {
                "hash": hashlib.sha256(content).hexdigest()[:32],
                "size": len(content),
                "bytes": content,
                "ctype": mimetypes.guess_type(p.name)[0] or "application/octet-stream",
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
    root = cfg_path.parent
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
    assets_cfg = cfg.get("assets") or {}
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
    meta = {
        "main_module": main_name,
        "compatibility_date": cfg.get("compatibility_date", time.strftime("%Y-%m-%d")),
        "bindings": bindings,
        "keep_bindings": ["secret_text", "secret_key"],
    }
    if cfg.get("compatibility_flags"):
        meta["compatibility_flags"] = cfg["compatibility_flags"]
    if a.dry_run:
        shown = {**meta, "bindings": redact_bindings(bindings)}
        if assets:
            shown["assets"] = {"jwt": "<completion-token>", **({"config": assets_conf} if assets_conf else {})}
        print(json.dumps({"worker": name, "modules": sorted(modules),
                          "assets": len(assets), "metadata": shown}, indent=2))
        print("(dry run; nothing sent)")
        return
    alias, acc = get_account(a.account)
    for b in bindings:
        if b["type"] == "secret_text":
            _secrets.append(b["text"])
    print(f"deploying '{name}' to account '{alias}'")
    if assets:
        meta["assets"] = {"jwt": upload_assets(acc, name, assets)}
        if assets_conf:
            meta["assets"]["config"] = assets_conf
    body, ctype = multipart(
        [("metadata", None, "application/json", json.dumps(meta))]
        + [(n, n, "application/javascript+module", c) for n, c in modules.items()])
    api(acc, "PUT", f"/accounts/{aid(acc)}/workers/scripts/{name}", data=body, ctype=ctype)
    if cfg.get("workers_dev", True) and not a.no_subdomain:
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


# ---------- KV ----------

def cmd_kv(a):
    _, acc = get_account(a.account)
    base = f"/accounts/{aid(acc)}/storage/kv/namespaces"
    q = lambda k: urllib.parse.quote(k, safe="")
    if a.sub == "list":
        for n in api(acc, "GET", base, query={"per_page": 100}):
            print(f"{n['id']}  {n['title']}")
    elif a.sub == "create":
        print(api(acc, "POST", base, body={"title": a.title})["id"])
    elif a.sub == "keys":
        for k in api(acc, "GET", f"{base}/{a.ns}/keys", query={"limit": 1000}):
            print(k["name"])
    elif a.sub == "get":
        sys.stdout.buffer.write(api(acc, "GET", f"{base}/{a.ns}/values/{q(a.key)}", raw=True))
    elif a.sub == "put":
        val = Path(a.file).read_bytes() if a.file else a.value.encode("utf-8")
        api(acc, "PUT", f"{base}/{a.ns}/values/{q(a.key)}", data=val, ctype="application/octet-stream")
        print("stored")
    elif a.sub == "delete":
        api(acc, "DELETE", f"{base}/{a.ns}/values/{q(a.key)}")
        print("deleted")


# ---------- R2 (bucket admin via API; large uploads via S3 multipart) ----------

def r2_creds(acc):
    r2 = acc.get("r2")
    if not r2:
        die("no R2 credentials for this account; run 'cfm accounts r2 <alias>'")
    return r2["key"], r2["secret"]


def _hm(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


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
    k = _hm(_hm(_hm(_hm(("AWS4" + secret).encode(), day), "auto"), "s3"), "aws4_request")
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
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

    def sub(parser):
        return parser.add_subparsers(dest="sub", required=True)

    s = add("accounts", cmd_accounts, help="manage saved accounts")
    ss = sub(s)
    x = ss.add_parser("add"); x.add_argument("alias"); x.add_argument("--account-id"); x.add_argument("--force", action="store_true")
    ss.add_parser("list")
    x = ss.add_parser("use"); x.add_argument("alias")
    x = ss.add_parser("remove"); x.add_argument("alias")
    x = ss.add_parser("check"); x.add_argument("alias", nargs="?")
    x = ss.add_parser("r2", help="save R2 S3 credentials for an account"); x.add_argument("alias")

    add("whoami", cmd_whoami, help="verify the current account and token")

    s = add("workers", cmd_workers, help="list or delete workers")
    ss = sub(s)
    ss.add_parser("list")
    x = ss.add_parser("delete"); x.add_argument("name")

    s = add("deploy", cmd_deploy, help="deploy a worker from wrangler.toml")
    s.add_argument("-c", "--config", default="wrangler.toml")
    s.add_argument("--name"); s.add_argument("--env"); s.add_argument("--dry-run", action="store_true")
    s.add_argument("--service-account", help="Firebase service-account JSON (default: *firebase-adminsdk*.json next to wrangler.toml)")
    s.add_argument("--no-assets", action="store_true"); s.add_argument("--no-subdomain", action="store_true")

    s = add("secret", cmd_secret, help="worker secrets")
    ss = sub(s)
    x = ss.add_parser("put"); x.add_argument("worker"); x.add_argument("key")
    x = ss.add_parser("list"); x.add_argument("worker")
    x = ss.add_parser("delete"); x.add_argument("worker"); x.add_argument("key")

    s = add("kv", cmd_kv, help="KV namespaces and values")
    ss = sub(s)
    ss.add_parser("list")
    x = ss.add_parser("create"); x.add_argument("title")
    x = ss.add_parser("keys"); x.add_argument("ns")
    x = ss.add_parser("get"); x.add_argument("ns"); x.add_argument("key")
    x = ss.add_parser("put"); x.add_argument("ns"); x.add_argument("key"); x.add_argument("value", nargs="?", default=""); x.add_argument("--file")
    x = ss.add_parser("delete"); x.add_argument("ns"); x.add_argument("key")

    s = add("r2", cmd_r2, help="R2 buckets and multipart uploads")
    ss = sub(s)
    ss.add_parser("list")
    x = ss.add_parser("create"); x.add_argument("name")
    x = ss.add_parser("delete"); x.add_argument("name")
    x = ss.add_parser("upload"); x.add_argument("bucket"); x.add_argument("file"); x.add_argument("--key")
    x.add_argument("--part-size", type=int, default=64, help="MiB per part"); x.add_argument("--threads", type=int, default=4)
    x = ss.add_parser("abort"); x.add_argument("bucket"); x.add_argument("key"); x.add_argument("--upload-id")

    s = add("dns", cmd_dns, help="zones, DNS records and cache purge")
    ss = sub(s)
    ss.add_parser("zones")
    x = ss.add_parser("list"); x.add_argument("zone")
    x = ss.add_parser("add"); x.add_argument("zone"); x.add_argument("name"); x.add_argument("content")
    x.add_argument("--type", default="A"); x.add_argument("--proxied", action="store_true"); x.add_argument("--comment")
    x.add_argument("--update", action="store_true", help="allow changing an existing record with the same name and type")
    x = ss.add_parser("delete"); x.add_argument("zone"); x.add_argument("id_or_name")
    x = ss.add_parser("purge"); x.add_argument("zone"); x.add_argument("--url", action="append", help="purge only this URL (repeatable); default: everything")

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
