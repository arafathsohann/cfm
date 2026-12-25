import io, json, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import cfm  # noqa: E402


class Args:
    def __init__(self, **kw):
        self.account = None
        self.force_account = False
        self.__dict__.update(kw)


class Store(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "DPAPI is Windows only")
    def test_dpapi_roundtrip(self):
        blob = cfm._dpapi(b"secret-token-123", True)
        self.assertNotIn(b"secret-token", blob)
        self.assertEqual(cfm._dpapi(blob, False), b"secret-token-123")

    def test_redact(self):
        with mock.patch.object(cfm, "_secrets", ["tok123"]):
            self.assertEqual(cfm.redact("auth tok123 failed"), "auth [redacted] failed")


class Mint(unittest.TestCase):
    GROUPS = [{"id": "a1", "scopes": ["com.cloudflare.api.account"]}, {"id": "z1", "scopes": ["com.cloudflare.api.account.zone"]},
              {"id": "u1", "scopes": ["com.cloudflare.api.user"]}, {"id": "x1", "scopes": ["com.cloudflare.edge.r2.bucket"]}]

    def run_mint(self, verified=True, accounts=("A",), store=None, save_error=None, **kw):
        calls = []

        def api(acc, method, path, body=None, **_):
            calls.append((method, path, body))
            self.assertEqual(acc, {"email": "me@example.com", "global_key": "gkey"})
            return {"/user": {"id": "U"}, "/user/tokens/permission_groups": self.GROUPS,
                    "/user/tokens": {"id": "T", "value": "newtok"}}.get(path)

        args = Args(**{"alias": "x", "force": False, "account_id": None, "email": None, "key_file": None, "key_stdin": True,
                       "token_name": "n", "expires_days": None, "dry_run": False, **kw})
        store = store or {"default": None, "accounts": {}}
        out, err = io.StringIO(), io.StringIO()
        error = None
        with mock.patch.object(cfm, "api", api), mock.patch.object(cfm, "_secrets", []), \
                mock.patch.object(cfm, "api_all", return_value=[{"id": i, "name": i} for i in accounts]), \
                mock.patch.object(cfm, "verify_token", return_value=verified), mock.patch.object(cfm.time, "sleep"), \
                mock.patch.object(cfm, "save_store", side_effect=save_error) as save, \
                mock.patch.object(sys, "stdin", io.StringIO("me@example.com\ngkey\n")), \
                mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            try:
                cfm.mint_account(args, store)
            except (cfm.CfError, OSError, SystemExit) as e:
                error = e
        self.assertNotIn("newtok", out.getvalue() + err.getvalue())
        self.assertNotIn("gkey", out.getvalue() + err.getvalue())
        return store, [c[:2] for c in calls], calls, save, error

    def test_creates_and_saves_only_the_token(self):
        store, _, calls, save, error = self.run_mint()
        self.assertIsNone(error)
        self.assertEqual(store, {"default": "x", "accounts": {"x": {"id": "A", "token": "newtok"}}})
        save.assert_called_once()
        policies = next(b for m, _, b in calls if m == "POST")["policies"]
        self.assertEqual([p["permission_groups"] for p in policies], [[{"id": "a1"}], [{"id": "z1"}], [{"id": "u1"}]])
        self.assertEqual(policies[1]["resources"], {"com.cloudflare.api.account.A": {"com.cloudflare.api.account.zone.*": "*"}})

    def test_token_is_deleted_when_not_saved(self):
        for kw in ({"verified": False}, {"save_error": OSError("disk full")}):
            _, made, _, _, error = self.run_mint(**kw)
            self.assertIsNotNone(error)
            self.assertIn(("DELETE", "/user/tokens/T"), made)

    def test_nothing_is_created_when_refused(self):
        existing = {"default": "x", "accounts": {"x": {"id": "A", "token": "old"}}}
        for kw in ({"dry_run": True}, {"accounts": ("A", "B")}, {"account_id": "Z"}, {"store": existing}, {"expires_days": 0}):
            _, made, _, save, _ = self.run_mint(**kw)
            self.assertNotIn(("POST", "/user/tokens"), made)
            save.assert_not_called()

    def test_api_auth_headers(self):
        for acc, want, absent in (({"email": "e@x", "global_key": "k"}, {"X-auth-email": "e@x", "X-auth-key": "k"}, "Authorization"),
                                  ({"token": "t"}, {"Authorization": "Bearer t"}, "X-auth-key")):
            with mock.patch.object(cfm.urllib.request, "urlopen") as urlopen:
                urlopen.return_value.__enter__.return_value.read.return_value = b'{"success": true, "result": {}}'
                cfm.api(acc, "GET", "/user")
                headers = urlopen.call_args[0][0].headers
            self.assertEqual({k: headers[k] for k in want}, want)
            self.assertNotIn(absent, headers)


class SigV4(unittest.TestCase):
    def test_signing_key_matches_aws_documented_vector(self):
        key = cfm.sigv4_key("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20150830", "us-east-1", "iam")
        self.assertEqual(key.hex(), "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9")


class Bindings(unittest.TestCase):
    def test_types(self):
        cfg = {"vars": {"A": "x", "N": 5, "J": {"k": 1}}, "kv_namespaces": [{"binding": "K", "id": "1"}],
               "r2_buckets": [{"binding": "R", "bucket_name": "b"}], "d1_databases": [{"binding": "D", "database_id": "9"}],
               "services": [{"binding": "S", "service": "svc"}], "ai": {"binding": "AI"},
               "queues": {"producers": [{"binding": "Q", "queue": "qq"}]}}
        got = {b["name"]: b for b in cfm.build_bindings(cfg)}
        self.assertEqual(got["N"], {"type": "plain_text", "name": "N", "text": "5"})
        self.assertEqual(got["J"]["type"], "json")
        self.assertEqual(got["K"]["namespace_id"], "1")
        self.assertEqual(got["D"]["id"], "9")
        self.assertEqual(got["AI"]["type"], "ai")
        self.assertEqual(got["Q"]["queue_name"], "qq")

    def test_dry_run_redaction(self):
        shown = cfm.redact_bindings([{"type": "plain_text", "name": "ADMIN_PASS", "text": "hunter2"},
                                     {"type": "secret_text", "name": "X", "text": "s"},
                                     {"type": "plain_text", "name": "NAME", "text": "ok"}])
        self.assertEqual([b["text"] for b in shown], ["<redacted>", "<redacted>", "ok"])


class Modules(unittest.TestCase):
    def test_follows_relative_imports_and_types(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "lib").mkdir()
            (d / "worker.js").write_text('import a from "./lib/a"; import d from "./data.json"; export default {}')
            (d / "lib" / "a.js").write_text('import b from "../b.mjs"; export default 1')
            (d / "b.mjs").write_text("export default 2")
            (d / "data.json").write_text("{}")
            found = cfm.collect_es_modules((d / "worker.js").resolve())
            self.assertEqual(sorted(p.name for p in found), ["a.js", "b.mjs", "data.json", "worker.js"])

    def test_multipart_shape(self):
        body, ctype = cfm.multipart([("metadata", None, "application/json", "{}"), ("w.js", "w.js", "x/y", b"A")])
        boundary = ctype.split("boundary=")[1]
        self.assertTrue(body.startswith(f"--{boundary}".encode()) and body.endswith(f"--{boundary}--\r\n".encode()))
        self.assertIn(b'name="w.js"; filename="w.js"', body)


class DeployAccount(unittest.TestCase):
    STORE = {"default": "main", "accounts": {"main": {"id": "A" * 32, "token": "t1"}, "other": {"id": "B" * 32, "token": "t2"}}}

    def pick(self, cfg, **kw):
        with mock.patch.object(cfm, "load_store", return_value=self.STORE), mock.patch.object(cfm, "_secrets", []):
            return cfm.pick_deploy_account(Args(**kw), cfg)

    def test_toml_account_selects_matching_alias(self):
        alias, acc, problem = self.pick({"account_id": "B" * 32})
        self.assertEqual((alias, problem), ("other", None))

    def test_default_when_toml_has_no_account(self):
        self.assertEqual(self.pick({})[0], "main")

    def test_explicit_alias_that_mismatches_toml_is_a_problem(self):
        alias, _, problem = self.pick({"account_id": "B" * 32}, account="main")
        self.assertIn("wrong account", problem)

    def test_unknown_toml_account_is_a_problem(self):
        self.assertIn("not a saved account", self.pick({"account_id": "C" * 32})[2])

    def test_force_account_overrides(self):
        self.assertIsNone(self.pick({"account_id": "B" * 32}, account="main", force_account=True)[2])


class Pagination(unittest.TestCase):
    def test_api_all_walks_pages(self):
        pages = {1: {"result": [1, 2], "result_info": {"total_pages": 2}}, 2: {"result": [3], "result_info": {"total_pages": 2}}}
        with mock.patch.object(cfm, "api", side_effect=lambda acc, m, p, query=None, full=False: pages[query["page"]]):
            self.assertEqual(cfm.api_all({}, "/x"), [1, 2, 3])

    def test_api_all_stops_on_short_page_without_total(self):
        with mock.patch.object(cfm, "api", return_value={"result": [1], "result_info": {}}) as m:
            self.assertEqual(cfm.api_all({}, "/x", per_page=100), [1])
            self.assertEqual(m.call_count, 1)


class FakeSock:
    def __init__(self, data):
        self.data, self.sent = data, b""

    def recv(self, n):
        out, self.data = self.data[:n], self.data[n:]
        return out

    def sendall(self, b):
        self.sent += b


def frame(op, payload, fin=1):
    n = len(payload)
    head = bytes([(fin << 7) | op]) + (bytes([n]) if n < 126 else bytes([126]) + n.to_bytes(2, "big"))
    return head + payload


class WebSocket(unittest.TestCase):
    def test_text_ping_fragments_and_close(self):
        big = b"x" * 300
        data = (frame(1, b"hello") + frame(9, b"hi") + frame(1, b"par", fin=0) + frame(0, b"ts") + frame(2, big) + frame(8, b""))
        sock = FakeSock(data)
        self.assertEqual(list(cfm.ws_messages(sock)), ["hello", "parts", big.decode()])
        self.assertEqual(sock.sent[0], 0x8A)  # a pong went out for the ping

    def test_format_tail_event(self):
        out = cfm.format_tail_event({"eventTimestamp": 0, "outcome": "ok", "event": {"request": {"method": "GET", "url": "https://x/"},
                                     "response": {"status": 200}}, "logs": [{"level": "log", "message": ["hi"]}]})
        self.assertIn("GET https://x/ -> 200", out)
        self.assertIn("log: hi", out)


class KvFiles(unittest.TestCase):
    def test_read_kv_file_dotenv_and_json(self):
        with tempfile.TemporaryDirectory() as d:
            env = Path(d) / "a.env"
            env.write_text('# c\nA=1\nB="two words"\nbad\n')
            js = Path(d) / "a.json"
            js.write_text(json.dumps({"A": "x", "N": 3}))
            self.assertEqual(cfm.read_kv_file(env), {"A": "1", "B": "two words"})
            self.assertEqual(cfm.read_kv_file(js), {"A": "x", "N": "3"})


if __name__ == "__main__":
    unittest.main()
