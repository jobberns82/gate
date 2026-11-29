import copy, json, os, tempfile, threading, unittest, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from app import clients, demo, overview
from app.config import Config
from app.server import App, make_handler

D = demo.data()
FRESH = copy.deepcopy(D)
FAIL = set()  # (methode, deel van het pad) dat mislukt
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

    def body(self):
        return json.loads(self.rfile.read(int(self.headers["Content-Length"])))

    def broken(self):
        SEEN.append((self.command, self.path))
        if any(m == self.command and part in self.path for m, part in FAIL):
            self.reply({"success": False, "errors": [{"message": "proefstoring"}]}, 500)
            return True

    def do_POST(self):
        body = self.body()
        if self.broken():
            return
        if self.path == "/api/tokens":
            return self.reply({"token": "npm-sleutel"})
        if self.path == "/api/nginx/proxy-hosts":
            D["hosts"].append({**body, "id": 99, "enabled": True})
            return self.reply({"id": 99}, 201)
        if self.path.endswith("/dns_records"):
            D["dns"].append({**body, "id": "nieuw"})
            return self.reply({"success": True, "result": {"id": "nieuw"}})
        self.reply({"success": True, "result": True})

    def do_PUT(self):
        body = self.body()
        if not self.broken():
            D["tunnels"][0]["config"] = body["config"]
            D["tunnels"][0]["ingress"] = body["config"]["ingress"]
            self.reply({"success": True, "result": {}})

    def do_DELETE(self):
        if self.broken():
            return
        last = self.path.rsplit("/", 1)[1]
        key = "hosts" if "proxy-hosts" in self.path else "dns"
        D[key][:] = [x for x in D[key] if str(x.get("id")) != last]
        self.reply({"success": True} if key == "dns" else True)

    def do_GET(self):
        if self.broken():
            return
        path = urlsplit(self.path).path
        if any(part in path for part in DENY):
            return self.reply({"success": False}, 403)
        if path == "/api/nginx/proxy-hosts":
            return self.reply(D["hosts"])
        if path == "/api/nginx/certificates":
            return self.reply(D["certs"])
        if path.endswith("/configurations"):
            result = {"config": {"warp-routing": {"enabled": False}, "ingress": D["tunnels"][0]["ingress"]}}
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
    data = {**FRESH, **changes}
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
        SEEN.clear(), DENY.clear(), FAIL.clear()
        D.clear(), D.update(copy.deepcopy(FRESH))
        for number, host in enumerate(D["hosts"], 10):
            host["id"] = number
        for number, record in enumerate(D["dns"]):
            record["id"] = f"r{number}"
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


class ActionTest(ServerTest):
    def setUp(self):
        super().setUp()
        self.configure()
        for route in D["tunnels"][0]["ingress"][:-1]:
            route.update(service="https://127.0.0.1:443", originRequest={"matchSNItoHost": True})
        D["apps"].append({"domain": f"*.{demo.DOMAIN}", "policies": D["apps"][0]["policies"]})
        SEEN.clear()

    def act(self, action, **body):
        status, result = self.call(f"/api/actions/{action}", body)
        self.assertEqual(status, 200)
        return result

    def routes(self):
        return [r.get("hostname") for r in D["tunnels"][0]["ingress"]]

    def writes(self):
        return [(m, p) for m, p in SEEN if m != "GET" and p != "/api/tokens"]

    def test_add(self):
        result = self.act("add", name="nieuw", port="9000", host="", websockets=True)
        self.assertTrue(result["ok"], result)
        name = f"nieuw.{demo.DOMAIN}"
        self.assertEqual(self.routes()[-2:], [name, None])
        self.assertEqual(D["tunnels"][0]["config"]["warp-routing"], {"enabled": False})
        self.assertEqual(D["tunnels"][0]["ingress"][-2]["originRequest"], {"matchSNItoHost": True})
        host = D["hosts"][-1]
        self.assertEqual((host["forward_host"], host["forward_port"], host["certificate_id"]), ("127.0.0.1", 9000, 1))
        self.assertEqual([m for m, _ in self.writes()], ["POST", "POST", "PUT"])

    def test_add_rolls_back(self):
        FAIL.add(("PUT", "configurations"))
        before = (len(D["hosts"]), len(D["dns"]), self.routes())
        result = self.act("add", name="nieuw", port="9000")
        self.assertFalse(result["ok"])
        self.assertIn("proefstoring", result["error"])
        self.assertEqual((len(D["hosts"]), len(D["dns"]), self.routes()), before)

    def test_add_refuses_without_writing(self):
        D["apps"].pop()
        result = self.act("add", name="nieuw", port="9000")
        self.assertTrue(result["needs_open"])
        D["dns"].append({"id": "a", "type": "A", "name": f"web.{demo.DOMAIN}", "content": "203.0.113.2"})
        for body in ({"name": "web", "port": "80", "allow_open": True}, {"name": "fotos"},
                     {"name": "a.b", "port": "80"}, {"name": "x", "port": "0"}):
            self.assertFalse(self.act("add", **body)["ok"], body)
        self.assertEqual(self.writes(), [])
        self.assertTrue(self.act("add", name="nieuw", port="9000", allow_open=True)["ok"])

    def test_disable_and_enable(self):
        name, before = f"fotos.{demo.DOMAIN}", copy.deepcopy(D["tunnels"][0]["ingress"])
        self.assertTrue(self.act("disable", host=name)["ok"])
        self.assertNotIn(name, self.routes())
        service = {s["host"]: s for s in self.call("/api/overview")[1]["services"]}[name]
        self.assertEqual((service["where"], service["problems"]), ("off", []))
        self.assertTrue(self.act("enable", host=name)["ok"])
        self.assertCountEqual(D["tunnels"][0]["ingress"], before)
        self.assertIsNone(D["tunnels"][0]["ingress"][-1].get("hostname"))
        self.assertEqual([m for m, _ in self.writes()], ["PUT", "PUT"])

    def test_delete(self):
        name = f"fotos.{demo.DOMAIN}"
        D["dns"].append({"id": "mx", "type": "MX", "name": name, "content": "mail.example.com"})
        self.assertFalse(self.act("delete", host=name, confirm="fout")["ok"])
        self.assertEqual(self.writes(), [])
        self.assertTrue(self.act("delete", host=name, confirm=name, delete_npm=True)["ok"])
        self.assertNotIn(name, self.routes())
        self.assertEqual([r["id"] for r in D["dns"] if r["name"] == name], ["mx"])
        self.assertFalse([h for h in D["hosts"] if name in h["domain_names"]])

    def test_delete_keeps_shared_host(self):
        name = f"fotos.{demo.DOMAIN}"
        D["hosts"][0]["domain_names"].append("ander.lan")
        self.assertTrue(self.act("delete", host=name, confirm=name, delete_npm=True)["ok"])
        self.assertTrue([h for h in D["hosts"] if name in h["domain_names"]])

    def test_revoke_and_demo(self):
        self.assertTrue(self.act("revoke", email="jij@voorbeeld.nl")["ok"])
        self.assertTrue(self.writes()[0][1].endswith("/access/organizations/revoke_user"))
        self.call("/api/settings", {"demo": True})
        SEEN.clear()
        self.assertFalse(self.act("revoke", email="jij@voorbeeld.nl")["ok"])
        self.assertEqual(SEEN, [])


# De servertests niet nog eens draaien via de subklasse.
for _name in [n for n in vars(ServerTest) if n.startswith("test_")]:
    setattr(ActionTest, _name, None)


if __name__ == "__main__":
    unittest.main()
