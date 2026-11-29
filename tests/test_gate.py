import json, os, tempfile, threading, unittest, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from app import clients, demo, overview
from app.config import Config
from app.server import App, make_handler

D = demo.data()
SEEN = []  # (methode, pad) van alles wat Gate opvraagt
DENY = set()


class Fake(BaseHTTPRequestHandler):
    """Nagebootste Cloudflare en NPM."""
    def log_message(self, *args):
        pass

    def reply(self, body, status=200):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        SEEN.append(("POST", self.path))
        self.rfile.read(int(self.headers["Content-Length"]))
        self.reply({"token": "npm-sleutel"})

    def do_GET(self):
        SEEN.append(("GET", self.path))
        path = urlsplit(self.path).path
        if any(part in path for part in DENY):
            return self.reply({"success": False}, 403)
        if path == "/api/nginx/proxy-hosts":
            return self.reply(D["hosts"])
        if path == "/api/nginx/certificates":
            return self.reply(D["certs"])
        if path.endswith("/configurations"):
            result = {"config": {"ingress": D["tunnels"][0]["ingress"]}}
        elif path == "/zones":
            result = [{"id": "z", "account": {"id": "a"}}]
        else:
            key = next(k for end, k in (("/dns_records", "dns"), ("/cfd_tunnel", "tunnels"),
                                        ("/access/apps", "apps"), ("/access_requests", "logins")) if path.endswith(end))
            result = D[key]
        self.reply({"success": True, "result": result})


def start(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


def build(**changes):
    data = {**D, **changes}
    _, services = overview.build(data["domain"], data["tunnels"], data["dns"], data["apps"], data["hosts"],
                                 data["npm_address"])
    return {s["label"]: s for s in services}


class OverviewTest(unittest.TestCase):
    def test_demo(self):
        s = build()
        self.assertEqual([s["fotos"][k] for k in ("where", "npm", "tunnel", "dns", "lock")],
                         ["outside", "ok", "ok", "ok", "locked"])
        self.assertEqual(s["fotos"]["problems"], [])
        self.assertEqual(s["status"]["lock"], "none")
        self.assertEqual((s["test"]["npm"], s["test"]["dns"]), ("bad", "bad"))
        self.assertEqual((s["server"]["where"], s["server"]["problems"]), ("home", []))
        self.assertEqual(s["oud"]["where"], "orphan")

    def test_unreadable_parts_give_no_false_alarms(self):
        s = build(apps=None)
        self.assertEqual(s["status"]["lock"], "unknown")
        self.assertEqual(s["status"]["problems"], [])
        s = build(tunnels=None)
        self.assertTrue(all(x["where"] == "unknown" and x["tunnel"] == "unknown" for x in s.values()))
        self.assertTrue(all(not x["problems"] for x in s.values()))
        s = build(hosts=None)
        self.assertEqual(s["fotos"]["npm"], "unknown")
        s = build(dns=None)
        self.assertEqual((s["fotos"]["dns"], s["fotos"]["problems"]), ("unknown", []))

    def test_protection(self):
        allow = {"decision": "allow", "include": [{"email": {}}]}
        bypass = {"decision": "bypass", "include": [{"everyone": {}}]}
        wild = {"domain": "*.x.nl", "policies": [allow]}
        check = lambda *apps: overview.protection("img.x.nl", list(apps))
        self.assertEqual(check(), "none")
        self.assertEqual(check(wild), "locked")
        self.assertEqual(check(wild, {"domain": "img.x.nl", "policies": [bypass]}), "open")
        self.assertEqual(check(wild, {"domain": "img.x.nl/open", "policies": [bypass]}), "partly")
        self.assertEqual(check({"domain": "img.x.nl/admin", "policies": [allow]}), "none")
        self.assertEqual(check({"domain": "img.x.nl", "policies": [{"decision": "allow",
                                "include": [{"everyone": {}}]}]}), "open")
        self.assertEqual(check({"destinations": [{"type": "public", "uri": "img.x.nl"}], "policies": []}), "locked")
        self.assertEqual(check({"domain": "img.x.nl"}), "unknown")

    def test_certificates(self):
        certs = [{"id": 1, "domain_names": ["*.x.nl"], "expires_on": "2000-01-01 00:00:00"}]
        self.assertEqual(overview.certificates(certs, [], "x.nl")[0]["state"], "bad")


class ConfigTest(unittest.TestCase):
    def test_password_stays_with_its_address(self):
        with tempfile.TemporaryDirectory() as folder:
            c = Config(os.path.join(folder, "c.json"))
            c.update({"npm_url": "10.0.0.2:81", "npm_email": "a@b.nl", "npm_password": "geheim123"})
            self.assertNotIn("geheim123", json.dumps(c.public()))
            c.update({"npm_password": ""})
            self.assertEqual(c.get()["npm_password"], "geheim123")
            c.update({"npm_url": "http://elders:81", "npm_password": ""})
            self.assertEqual(c.get()["npm_password"], "")
            self.assertEqual(os.stat(c.path).st_mode & 0o777, 0o600)
            with self.assertRaises(ValueError):
                c.update({"domain": "https://x.nl"})


class ServerTest(unittest.TestCase):
    def setUp(self):
        SEEN.clear(), DENY.clear()
        self.folder = tempfile.TemporaryDirectory()
        self.fake, self.fake_url = start(Fake)
        self.old, clients.CF_API = clients.CF_API, self.fake_url
        self.app = App(self.folder.name)
        self.web, self.url = start(make_handler(self.app))
        self.cookie = ""

    def tearDown(self):
        clients.CF_API = self.old
        for server in (self.web, self.fake):
            server.shutdown(), server.server_close()
        self.folder.cleanup()

    def call(self, path, body=None, headers=None):
        request = urllib.request.Request(self.url + path, None if body is None else json.dumps(body).encode(),
                                         {"Content-Type": "application/json", "Cookie": self.cookie, **(headers or {})})
        try:
            with urllib.request.urlopen(request) as r:
                if r.headers["Set-Cookie"]:
                    self.cookie = r.headers["Set-Cookie"].split(";")[0]
                raw = r.read()
                return r.status, json.loads(raw) if "json" in r.headers["Content-Type"] and path.startswith("/api") else raw
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def configure(self):
        self.assertEqual(self.call("/api/setup", {"password": "proefwachtwoord"})[0], 200)
        status, public = self.call("/api/settings", {
            "domain": demo.DOMAIN, "cf_token": "x" * 40, "npm_url": self.fake_url,
            "npm_email": "gate@voorbeeld.nl", "npm_password": "npm-geheim"})
        self.assertEqual(status, 200)
        self.assertNotIn("npm-geheim", json.dumps(public))
        self.assertNotIn("x" * 40, json.dumps(public))

    def test_login_required_and_home_only(self):
        self.assertEqual(self.call("/api/overview")[0], 401)
        self.assertEqual(self.call("/api/settings", {"demo": True})[0], 401)
        self.assertEqual(self.call("/", headers={"Cf-Connecting-Ip": "203.0.113.1"})[0], 403)
        self.assertEqual(self.call("/api/session", headers={"X-Forwarded-For": "8.8.8.8"})[0], 403)
        self.assertEqual(self.call("/api/setup", {"password": "proefwachtwoord"},
                                   {"X-Real-IP": "192.168.1.5"})[0], 403)
        self.assertEqual(self.call("/api/setup", {"password": "proefwachtwoord"},
                                   {"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.call("/../config.py")[0], 404)

    def test_reads_everything_and_changes_nothing(self):
        self.configure()
        status, result = self.call("/api/overview")
        self.assertEqual((status, result["errors"], result["complete"]), (200, [], True))
        self.assertEqual(len(result["services"]), 7)
        self.assertEqual([p for m, p in SEEN if m != "GET"], ["/api/tokens"])

    def test_missing_permission(self):
        self.configure()
        DENY.add("/access/apps")
        result = self.call("/api/overview")[1]
        self.assertFalse(result["complete"])
        self.assertIn("Apps and Policies", result["errors"][0])
        self.assertTrue(result["services"])

    def test_unreachable(self):
        self.configure()
        clients.CF_API = "http://127.0.0.1:1"
        result = self.call("/api/overview")[1]
        self.assertIn("niet bereikbaar", result["errors"][0])


if __name__ == "__main__":
    unittest.main()
