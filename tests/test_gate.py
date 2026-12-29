import hashlib
import base64
import copy, io, json, os, re, tempfile, threading, unittest, urllib.error, urllib.request, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from pathlib import Path
from unittest import mock

import fake
from app import check, clients, docker, engine as engine_module, overview, ports
from app import certs as certs_module
from app import server as server_module
from app.certs import number as certs_number
from app.clients import ApiError
from app.config import Config
from app.server import App, make_handler
from app.notify import INTERVAL
from app.push import b64, check_subscription, encrypt, unb64
from cryptography.hazmat.primitives.asymmetric import ec

D = fake.data()
FRESH = copy.deepcopy(D)
FAIL = set()  # (methode, deel van het pad) dat mislukt
SEEN = []  # (methode, pad) van alles wat Gate opvraagt
DENY = set()


class Fake(BaseHTTPRequestHandler):
    """Nagebootste Cloudflare."""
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
        if self.path.endswith("/access/policies"):
            number = f"p-nieuw{len(D['policies'])}"
            D["policies"][number] = {**body, "id": number, "reusable": True, "app_count": 0}
            return self.reply({"success": True, "result": D["policies"][number]})
        if self.path.endswith("/access/apps"):
            D["apps"].append({**body, "id": f"app-nieuw{len(D['apps'])}", "aud": "x", "policies": [
                {**D["policies"][link["id"]], "precedence": 1} for link in body["policies"]]})
            return self.reply({"success": True, "result": D["apps"][-1]})
        if self.path.endswith("/dns_records"):
            D["dns"].append({**body, "id": "nieuw"})
            return self.reply({"success": True, "result": {"id": "nieuw"}})
        self.reply({"success": True, "result": True})

    def do_PUT(self):
        body = self.body()
        if not self.broken():
            parts = urlsplit(self.path).path.split("/access/")
            if len(parts) == 2:
                kind, *rest = parts[1].split("/")
                if kind == "policies" or "policies" in rest:
                    number = rest[-1]
                    D["policies"][number] = {**body, "id": number, "reusable": True}
                    for app in D["apps"]:
                        app["policies"] = [{**D["policies"][number], "precedence": 1} if x.get("id") == number else x
                                           for x in app["policies"]]
                else:
                    app = next(a for a in D["apps"] if a.get("id") == rest[0])
                    app.update({**body, "policies": [{**D["policies"][x["id"]], "precedence": 1}
                                                     for x in body["policies"]]})
                return self.reply({"success": True, "result": {}})
            D["tunnels"][0]["config"] = body["config"]
            D["tunnels"][0]["ingress"] = body["config"]["ingress"]
            self.reply({"success": True, "result": {}})

    def do_DELETE(self):
        if self.broken():
            return
        last = self.path.rsplit("/", 1)[1]
        if "/access/" in self.path:
            if "/apps/" in self.path:
                D["apps"][:] = [a for a in D["apps"] if a.get("id") != last]
            else:
                D["policies"].pop(last, None)
            return self.reply({"success": True, "result": {"id": last}})
        D["dns"][:] = [x for x in D["dns"] if str(x.get("id")) != last]
        self.reply({"success": True})

    def do_GET(self):
        if self.broken():
            return
        path = urlsplit(self.path).path
        if path == "/":
            return self.reply({})
        if any(part in path for part in DENY):
            return self.reply({"success": False}, 403)
        if "/access/apps/" in path:
            found = next(a for a in D["apps"] if a.get("id") == path.rsplit("/", 1)[1])
            return self.reply({"success": True, "result": found})
        if "/access/policies/" in path:
            return self.reply({"success": True, "result": D["policies"][path.rsplit("/", 1)[1]]})
        if path.endswith("/access/policies"):
            return self.reply({"success": True, "result": list(D["policies"].values())})
        if path.endswith("/configurations"):
            result = {"config": {"warp-routing": {"enabled": False}, "ingress": D["tunnels"][0]["ingress"]}}
        elif path == "/zones":
            result = [{"id": "z", "account": {"id": "a"}}]
        else:
            key = next(k for end, k in (("/dns_records", "dns"), ("/cfd_tunnel", "tunnels"),
                                        ("/access/apps", "apps"), ("/access_requests", "logins")) if path.endswith(end))
            result = D[key]
        self.reply({"success": True, "result": result})


class FakeEngine:
    """Een reverse proxy in het geheugen, met dezelfde voorkant als de echte."""
    def read(self):
        return copy.deepcopy(D["hosts"]), copy.deepcopy(D["certs"])

    def healthy(self):
        return True

    def _fail(self, method):
        SEEN.append((method, "/api/nginx/proxy-hosts"))
        if any(m == method and part in "/api/nginx/proxy-hosts" for m, part in FAIL):
            raise ApiError("antwoordde met fout 500: proefstoring.", 500)

    def create_host(self, host):
        self._fail("POST")
        D["hosts"].append({**host, "id": 99, "enabled": True})
        return 99

    def update_host(self, number, fields):
        self._fail("PUT")
        next(h for h in D["hosts"] if h["id"] == number).update(fields)

    def delete_host(self, number):
        self._fail("DELETE")
        D["hosts"][:] = [h for h in D["hosts"] if h["id"] != number]

    def export(self):
        return copy.deepcopy(D["hosts"])

    def replace_hosts(self, hosts):
        D["hosts"][:] = copy.deepcopy(hosts)

    def issue(self, name, config):
        SEEN.append(("POST", "/certificates"))
        D["certs"].append({"id": 77, "nice_name": name, "domain_names": [name], "expires_on": "2099-01-01 00:00:00"})
        return 77

    def reload(self):
        pass

    def merge_certs(self, config):
        return []


def start(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


def build(**changes):
    data = {**FRESH, **changes}
    _, services = overview.build(data["domain"], data["tunnels"], data["dns"], data["apps"], data["hosts"],
                                 data["proxy_address"])
    return {s["label"]: s for s in services}


class OverviewTest(unittest.TestCase):
    def test_overview_of_example_data(self):
        s = build()
        self.assertEqual([s["fotos"][k] for k in ("where", "rproxy", "tunnel", "dns", "lock")],
                         ["outside", "ok", "ok", "ok", "locked"])
        self.assertEqual(s["fotos"]["problems"], [])
        self.assertEqual(s["status"]["lock"], "none")
        self.assertEqual((s["test"]["rproxy"], s["test"]["dns"]), ("bad", "bad"))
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
        self.assertEqual(s["fotos"]["rproxy"], "unknown")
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
    def test_settings_are_checked_and_private(self):
        with tempfile.TemporaryDirectory() as folder:
            c = Config(os.path.join(folder, "c.json"))
            c.update({"cf_token": "t" * 40, "server_ip": "10.0.0.2", "cert_email": "A@B.nl", "acme_staging": True})
            self.assertNotIn("t" * 40, json.dumps(c.public()))
            self.assertEqual((c.get()["cert_email"], c.get()["acme_staging"]), ("a@b.nl", True))
            c.update({"cf_token": ""})
            self.assertEqual(c.get()["cf_token"], "t" * 40)
            self.assertEqual(os.stat(c.path).st_mode & 0o777, 0o600)
            for bad in ({"domain": "https://x.nl"}, {"server_ip": "a b; c"}, {"cert_email": "geen"},
                        {"cf_token": "kort"}):
                with self.assertRaises(ValueError):
                    c.update(bad)


class EngineTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.calls, self.ok = [], True
        self.engine = engine_module.Engine(self.folder.name, run=self.fake_run)

    def tearDown(self):
        self.folder.cleanup()

    def fake_run(self, *args):
        self.calls.append(args)
        return self.ok, "proef"

    def host(self, **changes):
        return {"domain_names": ["app.voorbeeld.nl"], "forward_host": "192.0.2.5", "forward_port": 8080, **changes}

    def files(self):
        return self.engine.config(self.engine.hosts)

    def test_creates_checks_and_saves(self):
        number = self.engine.create_host(self.host(allow_websocket_upgrade=True))
        self.assertEqual(self.calls[0], ("-t",))
        text = self.files()[f"{number}.conf"]
        self.assertIn("proxy_pass http://192.0.2.5:8080;", text)
        self.assertIn("Upgrade $http_upgrade", text)
        self.assertNotIn("listen 443", text)  # zonder certificaat alleen http
        self.assertEqual(engine_module.Engine(self.folder.name, run=self.fake_run).hosts, self.engine.hosts)
        self.assertEqual(self.engine.read()[0][0]["meta"], {"nginx_online": True, "cert_missing": False})

    def test_refused_config_changes_nothing(self):
        self.engine.create_host(self.host())
        before = json.dumps(self.engine.hosts)
        self.ok = False
        with self.assertRaises(ApiError):
            self.engine.create_host(self.host(domain_names=["ander.voorbeeld.nl"]))
        with self.assertRaises(ApiError):
            self.engine.update_host(1, {"forward_port": 9000})
        self.assertEqual(json.dumps(self.engine.hosts), before)
        self.assertEqual(len(os.listdir(os.path.join(self.engine.root, "hosts"))), 1)

    def test_unknown_name_on_https_gets_nothing(self):
        self.engine.create_host(self.host())
        self.assertNotIn("onbekend.conf", self.files())  # zonder certificaat luistert niets op 443
        self.engine.certs.path = lambda number: "/cert"
        self.engine.create_host(self.host(domain_names=["veilig.voorbeeld.nl"], certificate_id=1))
        fallback = self.files()["onbekend.conf"]
        self.assertIn("default_server", fallback)
        self.assertIn("return 444;", fallback)

    def test_stopped_nginx_refuses_changes_and_is_restarted(self):
        self.engine.create_host(self.host())
        self.engine.process = mock.Mock(poll=lambda: 1)
        with self.assertRaises(ApiError):
            self.engine.create_host(self.host(domain_names=["ander.voorbeeld.nl"]))
        self.assertEqual(len(self.engine.hosts), 1)
        with mock.patch.object(self.engine, "_spawn") as spawn:
            self.engine.retry()
        spawn.assert_called_once()

    def test_failed_reload_keeps_the_old_hosts(self):
        self.engine.create_host(self.host())
        self.engine.process = mock.Mock(poll=lambda: None)
        self.engine.run = lambda *args: (args[0] == "-t", "proef")  # controle goed, herladen mislukt
        with self.assertRaises(ApiError):
            self.engine.create_host(self.host(domain_names=["ander.voorbeeld.nl"]))
        self.assertEqual(len(self.engine.hosts), 1)
        self.assertEqual(len(engine_module.Engine(self.folder.name).hosts), 1)
        self.assertEqual(len(os.listdir(os.path.join(self.engine.root, "hosts"))), 1)

    def test_input_cannot_inject_config(self):
        for bad in ({"domain_names": ["a.nl; } server {"]}, {"domain_names": ["a.nl\nreturn 200"]},
                    {"forward_host": "1.2.3.4;"}, {"forward_host": "a b"}, {"forward_port": "80"},
                    {"forward_port": 0}, {"forward_scheme": "ftp"}, {"domain_names": []}):
            with self.assertRaises(ValueError, msg=bad):
                self.engine.create_host(self.host(**bad))
        self.assertEqual(self.engine.hosts, [])
        self.engine.create_host(self.host())
        with self.assertRaises(ApiError):  # dezelfde naam twee keer
            self.engine.create_host(self.host())

    def test_reach_needs_two_failures_and_recovers(self):
        from app.reach import Reach
        self.engine.create_host(self.host())
        self.engine.create_host({"domain_names": ["oud.voorbeeld.nl"], "kind": "redirect", "redirect_to": "https://a.nl"})
        up = {"value": False}
        asked = []
        reach = Reach(self.engine, probe=lambda *target: asked.append(target) or up["value"])
        reach.round(now=100)
        self.assertEqual(asked, [("app.voorbeeld.nl", False)])  # zonder certificaat via http; een doorverwijzing telt niet mee
        self.assertIsNone(reach.down("app.voorbeeld.nl"))
        reach.round(now=160)
        self.assertEqual(reach.down("app.voorbeeld.nl"), 100)
        up["value"] = True
        reach.round(now=220)
        self.assertIsNone(reach.down("app.voorbeeld.nl"))
        self.assertIsNone(reach.down("bestaat.niet"))

    def test_backup_roundtrip(self):
        from app import backup
        config = Config(os.path.join(self.folder.name, "config.json"))
        config.update({"domain": "voorbeeld.nl", "cf_token": "x" * 40, "server_ip": "192.0.2.10"})
        first = self.engine.create_host(self.host())
        self.engine.create_host({"domain_names": ["oud.voorbeeld.nl"], "kind": "redirect", "redirect_to": "https://nieuw.voorbeeld.nl"})
        made = backup.make("1.0", config, self.engine)
        text = json.dumps(made)
        self.assertNotIn("x" * 40, text)
        self.assertNotIn("cf_token", text)
        self.engine.delete_host(first)
        settings, hosts = backup.parse(json.loads(text))
        self.assertEqual(settings["domain"], "voorbeeld.nl")
        self.engine.replace_hosts(hosts)
        self.assertEqual(sorted(h["id"] for h in self.engine.hosts), [1, 2])
        self.assertIn("1.conf", self.files())

    def test_backup_refuses_bad_files(self):
        from app import backup
        good = {"format": "gate-backup", "version": 1, "settings": {}, "hosts": []}
        backup.parse(good)
        for bad in (None, [], {"format": "anders", "version": 1}, {**good, "version": 9}, {**good, "hosts": "nee"},
                    {**good, "hosts": [self.host(id=1, forward_port="x")]},
                    {**good, "hosts": [self.host(id=1), self.host(id=2)]},
                    {**good, "hosts": [self.host(id=1), self.host(id=1, domain_names=["b.voorbeeld.nl"])]}):
            with self.assertRaises(ApiError, msg=str(bad)[:60]):
                backup.parse(bad)

    def test_failed_replace_changes_nothing(self):
        self.engine.create_host(self.host())
        before = self.engine.export()
        self.ok = False
        with self.assertRaises(ApiError):
            self.engine.replace_hosts([{**self.host(domain_names=["b.voorbeeld.nl"]), "id": 5}])
        self.assertEqual(self.engine.export(), before)

    def test_redirect_and_404_hosts(self):
        number = self.engine.create_host({"domain_names": ["oud.voorbeeld.nl"], "kind": "redirect",
                                          "redirect_to": "https://nieuw.voorbeeld.nl/"})
        text = self.files()[f"{number}.conf"]
        self.assertIn("return 301 https://nieuw.voorbeeld.nl$request_uri;", text)
        self.assertNotIn("proxy_pass", text)
        other = self.engine.create_host({"domain_names": ["weg.voorbeeld.nl"], "kind": "redirect",
                                         "redirect_to": "http://a.nl:81", "keep_path": False})
        self.assertIn("return 301 http://a.nl:81;", self.files()[f"{other}.conf"])
        dead = self.engine.create_host({"domain_names": ["leeg.voorbeeld.nl"], "kind": "dead"})
        self.assertIn("return 404;", self.files()[f"{dead}.conf"])
        for bad in ("nieuw.nl", "https://a.nl;return 200", "https://a.nl/pad", "ftp://a.nl", "https://a b"):
            with self.assertRaises(ValueError, msg=bad):
                self.engine.create_host({"domain_names": ["x.voorbeeld.nl"], "kind": "redirect", "redirect_to": bad})
        with self.assertRaises(ValueError):
            self.engine.create_host({"domain_names": ["x.voorbeeld.nl"], "kind": "anders"})

    def test_https_only_with_an_existing_certificate(self):
        number = certs_number("app.voorbeeld.nl")
        live = os.path.join(self.folder.name, "letsencrypt", "live", "app.voorbeeld.nl")
        os.makedirs(live)
        self.engine.create_host(self.host(certificate_id=number, ssl_forced=True, http2_support=True))
        self.assertNotIn("listen 443", self.files()["1.conf"])  # certificaat ontbreekt: geen kapotte config
        for name in ("cert.pem", "fullchain.pem", "privkey.pem"):
            open(os.path.join(live, name), "w").close()
        text = self.files()["1.conf"]
        self.assertIn("return 301 https://$host$request_uri;", text)
        self.assertIn(f"ssl_certificate {live}/fullchain.pem;", text)

    def test_a_stopped_nginx_is_reported(self):
        class Dead:
            def poll(self):
                return 1
        self.engine.create_host(self.host())
        self.engine.process = Dead()
        self.assertFalse(self.engine.healthy())
        with self.assertRaisesRegex(ApiError, "80 en 443"):
            self.engine.reload()

    def test_disabled_and_deleted_hosts_leave_no_config(self):
        number = self.engine.create_host(self.host(forward_scheme="https"))
        self.assertIn("proxy_ssl_verify off;", self.files()[f"{number}.conf"])
        self.engine.update_host(number, {"enabled": False})
        self.assertEqual(self.files(), {})
        self.engine.delete_host(number)
        self.assertEqual(self.engine.hosts, [])
        with self.assertRaises(ApiError):
            self.engine.update_host(number, {"forward_port": 1})


    def test_one_refused_host_does_not_stop_the_others(self):
        self.engine.create_host(self.host())
        self.engine.create_host(self.host(domain_names=["nas.voorbeeld.nl"], forward_host="nas"))
        folder, found = os.path.join(self.folder.name, "nginx", "hosts"), []

        def nginx(*args):  # de hostnaam "nas" is (nog) niet te vinden
            texts = [f.read_text(encoding="utf-8") for f in Path(self.folder.name, "nginx", "proef").iterdir()]
            return bool(found) or not any("http://nas:" in t for t in texts), "host not found in upstream"
        self.engine.run = nginx
        self.engine._load()
        self.assertEqual((self.engine.refused, os.listdir(folder)), ({2}, ["1.conf"]))
        self.assertEqual([h["meta"]["nginx_online"] for h in self.engine.read()[0]], [True, False])
        self.engine.update_host(1, {"forward_port": 9000})  # de rest blijft te wijzigen
        self.assertEqual((self.engine.refused, os.listdir(folder)), ({2}, ["1.conf"]))
        with self.assertRaises(ApiError):  # de foute host zelf opslaan met dezelfde fout kan niet
            self.engine.update_host(2, {"forward_port": 9000})
        found.append(True)
        self.engine.retry()
        self.assertEqual((self.engine.refused, sorted(os.listdir(folder))), (set(), ["1.conf", "2.conf"]))


class CertsTest(unittest.TestCase):
    CONFIG = {"cf_token": "t" * 40, "cert_email": "a@b.nl", "acme_staging": False, "domain": "voorbeeld.nl"}

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.certs = certs_module.Certs(self.folder.name)
        self.calls = []
        self.certs._certbot = lambda *args, **kw: self.calls.append(args)

    def tearDown(self):
        self.folder.cleanup()

    def lineage(self, name, test, names=None):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        from datetime import datetime, timedelta, timezone
        key = ec.generate_private_key(ec.SECP256R1())
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "(STAGING) Proef" if test else "Proef CA")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                .issuer_name(issuer).public_key(key.public_key()).serial_number(1)
                .not_valid_before(now).not_valid_after(now + timedelta(days=60))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names or [name]]), False)
                .sign(key, hashes.SHA256()))
        folder = os.path.join(self.certs.live, name)
        os.makedirs(folder)
        for part in ("cert", "fullchain", "privkey"):  # alleen de inhoud van cert.pem wordt gelezen
            with open(os.path.join(folder, f"{part}.pem"), "wb") as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM))

    def test_missing_symlinks_are_restored_from_the_newest_files(self):
        archive = os.path.join(self.certs.base, "archive", "voorbeeld.nl")
        os.makedirs(archive)
        for number, parts in ((1, certs_module.PARTS), (2, certs_module.PARTS), (3, ("cert",))):  # 3 is onvolledig
            for part in parts:
                with open(os.path.join(archive, f"{part}{number}.pem"), "w") as f:
                    f.write(f"{part}{number}")
        self.assertEqual(self.certs._lineages(), [])
        self.certs.relink()
        self.assertEqual(self.certs._lineages(), ["voorbeeld.nl"])
        self.assertEqual(os.readlink(os.path.join(self.certs.live, "voorbeeld.nl", "privkey.pem")),
                         "../../archive/voorbeeld.nl/privkey2.pem")
        os.remove(os.path.join(self.certs.live, "voorbeeld.nl", "chain.pem"))
        self.certs.relink()  # deels aanwezig: niets aanraken
        self.assertFalse(os.path.lexists(os.path.join(self.certs.live, "voorbeeld.nl", "chain.pem")))

    def test_unusable_leftovers_do_not_get_in_the_way(self):
        os.makedirs(os.path.join(self.certs.live, "voorbeeld.nl"))  # leeg: de symlinks zijn weg
        os.makedirs(os.path.join(self.certs.base, "renewal"))
        Path(self.certs.base, "renewal", "voorbeeld.nl.conf").write_text("oud")
        self.certs.issue("a.voorbeeld.nl", self.CONFIG)
        self.assertEqual(len(self.calls), 1)
        self.assertFalse(os.path.exists(os.path.join(self.certs.live, "voorbeeld.nl")))
        self.assertEqual(len(list(Path(self.certs.base).glob("onbruikbaar-*/renewal-voorbeeld.nl.conf"))), 1)

    def test_listing_marks_test_certificates(self):
        self.lineage("a.voorbeeld.nl", True)
        self.lineage("b.voorbeeld.nl", False)
        found = {c["domain_names"][0]: c for c in self.certs.listing()}
        self.assertTrue(found["a.voorbeeld.nl"]["test"])
        self.assertTrue(found["a.voorbeeld.nl"]["nice_name"].endswith("(test)"))
        self.assertFalse(found["b.voorbeeld.nl"]["test"])
        self.assertEqual(found["a.voorbeeld.nl"]["id"], certs_number("a.voorbeeld.nl"))

    def test_a_test_certificate_is_replaced_once_testing_is_over(self):
        self.lineage("voorbeeld.nl", True, ["voorbeeld.nl", "*.voorbeeld.nl"])
        testing = {**self.CONFIG, "acme_staging": True}
        self.assertEqual(self.certs.issue("a.voorbeeld.nl", testing), certs_number("voorbeeld.nl"))
        self.assertEqual(self.calls, [])  # tijdens het testen blijft het bestaande certificaat
        self.assertEqual(self.certs.replace_test(testing), [])
        self.assertEqual(self.certs.issue("a.voorbeeld.nl", self.CONFIG), certs_number("voorbeeld.nl"))
        self.assertIn("--force-renewal", self.calls[0])
        self.assertNotIn("--staging", self.calls[0])

    def test_renew_does_not_wait_and_keeps_what_succeeded(self):
        seen = []
        def certbot(*args, **kw):
            seen.append(args)
            raise ApiError("een certificaat mislukt")
        self.certs._certbot = certbot
        listings = iter([[{"id": 1, "expires_on": "oud"}], [{"id": 1, "expires_on": "nieuw"}]])
        self.certs.listing = lambda: next(listings)
        self.certs._lineages = lambda: ["voorbeeld.nl"]
        os.makedirs(os.path.dirname(self.certs.credentials), exist_ok=True)
        self.assertTrue(self.certs.renew({"cf_token": "x" * 40}))
        self.assertIn("--no-random-sleep-on-renew", seen[0])

    def test_replace_all_test_certificates_but_keep_real_ones(self):
        self.lineage("a.voorbeeld.nl", True)
        self.lineage("b.voorbeeld.nl", False)
        self.assertEqual(self.certs.replace_test(self.CONFIG), ["a.voorbeeld.nl"])
        self.assertEqual(len(self.calls), 1)
        self.assertIn("a.voorbeeld.nl", self.calls[0])

    def test_failed_replacement_keeps_the_test_certificate(self):
        self.lineage("a.voorbeeld.nl", True)
        def broken(*args, **kw):
            raise ApiError("nee")
        self.certs._certbot = broken
        self.assertEqual(self.certs.replace_test(self.CONFIG), [])
        self.assertTrue(self.certs.path(certs_number("a.voorbeeld.nl")))


    def test_names_in_the_domain_share_one_wildcard(self):
        number = self.certs.issue("a.voorbeeld.nl", self.CONFIG)
        self.assertEqual(number, certs_number("voorbeeld.nl"))
        args = self.calls[0]
        self.assertEqual(args[args.index("--cert-name") + 1], "voorbeeld.nl")
        self.assertEqual([args[i + 1] for i, a in enumerate(args) if a == "-d"], ["voorbeeld.nl", "*.voorbeeld.nl"])
        self.lineage("voorbeeld.nl", False, ["voorbeeld.nl", "*.voorbeeld.nl"])
        self.calls.clear()
        self.assertEqual(self.certs.issue("b.voorbeeld.nl", self.CONFIG), number)
        self.assertEqual(self.calls, [])  # het bestaande wildcard wordt hergebruikt
        self.assertEqual(self.certs.listing()[0]["nice_name"], "*.voorbeeld.nl")

    def test_deeper_or_foreign_names_get_their_own_certificate(self):
        self.assertEqual(self.certs.issue("a.b.voorbeeld.nl", self.CONFIG), certs_number("a.b.voorbeeld.nl"))
        self.assertEqual(self.certs.issue("x.anders.nl", self.CONFIG), certs_number("x.anders.nl"))
        self.assertEqual([c[c.index("-d") + 1] for c in self.calls], ["a.b.voorbeeld.nl", "x.anders.nl"])

    def test_a_wildcard_test_certificate_is_replaced_with_all_its_names(self):
        self.lineage("voorbeeld.nl", True, ["voorbeeld.nl", "*.voorbeeld.nl"])
        self.assertEqual(self.certs.replace_test(self.CONFIG), ["voorbeeld.nl"])
        args = self.calls[0]
        self.assertEqual([args[i + 1] for i, a in enumerate(args) if a == "-d"], ["voorbeeld.nl", "*.voorbeeld.nl"])

    def test_wildcard_covers(self):
        covers = certs_module.wildcard_covers
        self.assertTrue(covers("voorbeeld.nl", "voorbeeld.nl"))
        self.assertTrue(covers("a.voorbeeld.nl", "voorbeeld.nl"))
        self.assertFalse(covers("a.b.voorbeeld.nl", "voorbeeld.nl"))
        self.assertFalse(covers("xvoorbeeld.nl", "voorbeeld.nl"))
        self.assertFalse(covers("a.voorbeeld.nl", ""))


class MergeTest(unittest.TestCase):
    CONFIG = CertsTest.CONFIG

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.engine = engine_module.Engine(self.folder.name, run=lambda *a: (True, ""))
        self.calls, self.deleted = [], []
        self.engine.certs._certbot = lambda *a, **kw: self.calls.append(a)
        self.engine.certs.delete = self.deleted.append
        self.helper = CertsTest("test_wildcard_covers")
        self.helper.certs = self.engine.certs

    def tearDown(self):
        self.folder.cleanup()

    def host(self, name, cert):
        return {"domain_names": [name], "forward_host": "192.0.2.5", "forward_port": 8080, "certificate_id": cert}

    def test_hosts_with_their_own_certificate_move_to_the_wildcard(self):
        for name in ("a.voorbeeld.nl", "b.voorbeeld.nl", "a.b.voorbeeld.nl"):
            self.helper.lineage(name, True)
        for name in ("a.voorbeeld.nl", "b.voorbeeld.nl", "a.b.voorbeeld.nl"):
            self.engine.create_host(self.host(name, certs_number(name)))
        def issue(name, config):
            self.helper.lineage("voorbeeld.nl", True, ["voorbeeld.nl", "*.voorbeeld.nl"])
            return certs_number("voorbeeld.nl")
        with mock.patch.object(self.engine.certs, "issue", issue):
            self.assertEqual(self.engine.merge_certs(self.CONFIG), ["a.voorbeeld.nl", "b.voorbeeld.nl"])
        ids = {h["domain_names"][0]: h["certificate_id"] for h in self.engine.hosts}
        self.assertEqual(ids["a.voorbeeld.nl"], certs_number("voorbeeld.nl"))
        self.assertEqual(ids["b.voorbeeld.nl"], certs_number("voorbeeld.nl"))
        self.assertEqual(ids["a.b.voorbeeld.nl"], certs_number("a.b.voorbeeld.nl"))  # dieper: houdt eigen certificaat
        self.assertEqual(sorted(self.deleted), ["a.voorbeeld.nl", "b.voorbeeld.nl"])
        self.assertEqual(self.engine.merge_certs(self.CONFIG), [])  # tweede keer: niets meer te doen

    def test_a_missing_certificate_is_reported_and_requested_again(self):
        number = certs_number("voorbeeld.nl")
        self.engine.create_host(self.host("a.voorbeeld.nl", number))
        self.assertNotIn("listen 443", self.engine.config(self.engine.hosts)["1.conf"])
        hosts = self.engine.read()[0]
        _, services = overview.build("voorbeeld.nl", [], [], [], hosts, "192.0.2.10")
        self.assertEqual(services[0]["rproxy"], "bad")
        self.assertIn("certificaat ontbreekt", services[0]["problems"][0]["text"])

        def issue(*args, **kw):
            self.helper.lineage("voorbeeld.nl", False, ["voorbeeld.nl", "*.voorbeeld.nl"])
            return number
        with mock.patch.object(self.engine.certs, "issue", issue):
            self.assertEqual(self.engine.merge_certs(self.CONFIG), ["voorbeeld.nl"])
        self.assertEqual(self.engine.missing_certs(), [])
        self.assertIn("listen 443", self.engine.config(self.engine.hosts)["1.conf"])
        self.assertEqual(self.engine.merge_certs(self.CONFIG), [])

    def test_failed_request_changes_nothing(self):
        self.helper.lineage("a.voorbeeld.nl", True)
        self.engine.create_host(self.host("a.voorbeeld.nl", certs_number("a.voorbeeld.nl")))
        def broken(*args, **kw):
            raise ApiError("nee")
        self.engine.certs._certbot = broken
        with self.assertRaises(ApiError):
            self.engine.merge_certs(self.CONFIG)
        self.assertEqual(self.engine.hosts[0]["certificate_id"], certs_number("a.voorbeeld.nl"))
        self.assertEqual(self.deleted, [])

    def test_nothing_happens_without_settings(self):
        self.assertEqual(self.engine.merge_certs({**self.CONFIG, "cf_token": ""}), [])


class DockerTest(unittest.TestCase):
    RAW = [
        {"Names": ["/fotos"], "Image": "photoprism:latest", "State": "running",
         "Ports": [{"Type": "tcp", "PrivatePort": 2342, "PublicPort": 2342}, {"Type": "udp", "PrivatePort": 1}]},
        {"Names": ["/gate"], "State": "running", "Ports": [{"Type": "tcp", "PrivatePort": 8080, "PublicPort": 8197}]},
        {"Names": ["/oud"], "State": "exited", "Ports": [{"Type": "tcp", "PrivatePort": 80, "PublicPort": 81}]},
        {"Names": ["/db"], "State": "running", "Ports": []},
        {"Names": ["/dock"], "State": "running", "Ports": [], "HostConfig": {"NetworkMode": "host"}},
        {"Names": ["/intern"], "State": "running", "Ports": [{"Type": "tcp", "PrivatePort": 3000}],
         "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.17.0.9"}}}},
    ]

    def test_lists_running_containers_with_a_usable_address(self):
        found = docker.containers(self.RAW, "192.0.2.5")
        self.assertEqual([c["name"] for c in found], ["dock", "fotos", "intern"])
        self.assertEqual((found[0]["ports"], found[0]["address"]), ([], "192.0.2.5"))  # hostnetwerk: poort onbekend
        self.assertEqual(found[1]["ports"], [{"port": 2342, "private": 2342, "address": "192.0.2.5"}])
        self.assertEqual(found[2]["ports"][0]["address"], "172.17.0.9")
        self.assertEqual(docker.containers(None, "x"), [])
        self.assertIsNone(docker.read("/bestaat/niet"))

    def test_marks_containers_without_access(self):
        found = docker.containers(self.RAW, "192.0.2.5")
        hosts = [{"domain_names": ["foto.voorbeeld.nl"], "forward_host": "192.0.2.5", "forward_port": 2342}]
        docker.coverage(found, hosts)
        self.assertEqual([(c["name"], c["covered"]) for c in found], [("dock", False), ("fotos", True), ("intern", False)])
        self.assertEqual(found[1]["hosts"], ["foto.voorbeeld.nl"])


class StaticTest(unittest.TestCase):
    """De schermen bestaan uit losse bestanden: elk bestand dat de pagina nodig heeft, moet ook echt te laden zijn."""
    FOLDER = Path(server_module.STATIC)

    def test_every_file_is_served_and_exists(self):
        self.assertEqual(set(server_module.FILES.values()), {p.name for p in self.FOLDER.iterdir()})

    def test_imports_and_links_exist(self):
        page = (self.FOLDER / "index.html").read_text()
        wanted = re.findall(r'(?:src|href)="/([^"]+)"', page)
        for script in self.FOLDER.glob("*.js"):
            for names, target in re.findall(r'import \{([^}]+)\} from "\./([^"]+)"', script.read_text()):
                wanted.append(target)
                source = (self.FOLDER / target).read_text()
                for name in names.split(","):
                    self.assertRegex(source, rf"export (async )?(function|const|class) {name.strip()}\b", f"{script.name}: {name}")
        self.assertGreater(len(wanted), 10)
        for name in wanted:
            self.assertIn(f"/{name}", server_module.FILES)

    def test_no_inline_code_or_raw_html(self):
        page = (self.FOLDER / "index.html").read_text()
        self.assertNotRegex(page, r"<script>|<style|style=|\son\w+=")  # dat houdt het beveiligingsbeleid ook tegen
        for name in ("app", "core", "store", "actions", "pages", "service", "settings"):
            self.assertNotRegex((self.FOLDER / f"{name}.js").read_text(), r"innerHTML|insertAdjacentHTML|eval\(|document\.write")


class ServerTest(unittest.TestCase):
    def setUp(self):
        SEEN.clear(), DENY.clear(), FAIL.clear()
        D.clear(), D.update(copy.deepcopy(FRESH))
        for number, host in enumerate(D["hosts"], 10):
            host["id"] = number
        D["policies"] = {p["id"]: copy.deepcopy(p)
                         for p in [*D["policies"], *(p for a in D["apps"] for p in a["policies"])]}
        for number, record in enumerate(D["dns"]):
            record["id"] = f"r{number}"
        self.folder = tempfile.TemporaryDirectory()
        self.fake, self.fake_url = start(Fake)
        self.old, clients.CF_API = clients.CF_API, self.fake_url
        self.app = App(self.folder.name, FakeEngine())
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
            "domain": fake.DOMAIN, "cf_token": "x" * 40, "server_ip": "127.0.0.1",
            "cert_email": "gate@voorbeeld.nl"})
        self.assertEqual(status, 200)
        self.assertNotIn("x" * 40, json.dumps(public))

    def test_certificate_download_needs_password(self):
        self.app.engine.certs = certs_module.Certs(self.folder.name)
        live = Path(self.folder.name, "letsencrypt", "live", "voorbeeld.nl")
        live.mkdir(parents=True)
        for part in ("cert", "chain", "fullchain", "privkey"):
            (live / f"{part}.pem").write_text(part)
        path, wanted = "/api/certificates/download", certs_number("voorbeeld.nl")
        self.assertEqual(self.call(path, {"id": wanted, "password": "proefwachtwoord"})[0], 401)  # niet ingelogd
        self.configure()
        self.assertEqual(self.call(path, {"id": wanted, "password": "fout"})[0], 403)
        self.assertEqual(self.call(path, {"id": wanted})[0], 403)
        self.assertEqual(self.call(path, {"id": "../../auth", "password": "proefwachtwoord"})[0], 404)
        request = urllib.request.Request(self.url + path, json.dumps({"id": wanted, "password": "proefwachtwoord"}).encode(),
                                         {"Content-Type": "application/json", "Cookie": self.cookie})
        with urllib.request.urlopen(request) as r:
            pack = zipfile.ZipFile(io.BytesIO(r.read()))
            self.assertIn("certificaat-voorbeeld.nl.zip", r.headers["Content-Disposition"])
        self.assertEqual(pack.read("voorbeeld.nl/privkey.pem"), b"privkey")
        self.assertEqual(len(pack.namelist()), 4)
        self.assertEqual(self.call("/api/log")[1]["items"][0]["title"], "Certificaat gedownload")

    def test_login_required_and_home_only(self):
        self.assertEqual(self.call("/api/overview")[0], 401)
        self.assertEqual(self.call("/api/settings", {"domain": "x.nl"})[0], 401)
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
        self.assertEqual([p for m, p in SEEN if m != "GET"], [])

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


class PasskeyTest(ServerTest):
    """Passkeys: een nagebouwd apparaat met een echte sleutel, en alle manieren waarop het fout moet gaan."""
    PW = "proefwachtwoord"
    HOST = "gate.voorbeeld.nl"
    ADRES = "https://gate.voorbeeld.nl"

    def setUp(self):
        super().setUp()
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        self.key, self.other = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
        self.pub = self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo)
        self.id = os.urandom(20)

    def ready(self):
        self.assertEqual(self.call("/api/setup", {"password": self.PW})[0], 200)

    @staticmethod
    def b64(data):
        return base64.urlsafe_b64encode(data).decode().rstrip("=")

    def auth(self, flags, count, host=None):
        return hashlib.sha256((host or self.HOST).encode()).digest() + bytes([flags]) + count.to_bytes(4, "big")

    def client(self, kind, challenge, origin=None):
        return json.dumps({"type": kind, "challenge": challenge, "origin": origin or self.ADRES}).encode()

    def add(self, password=None, **o):
        status, start = self.call("/api/passkeys/start", {"wachtwoord": password or self.PW})
        if status != 200:
            return status
        auth = self.auth(o.get("flags", 0x45), 0, o.get("host")) + bytes(16) + len(self.id).to_bytes(2, "big") + self.id
        body = {"id": self.b64(self.id), "auth": self.b64(auth), "sleutel": self.b64(self.pub), "alg": -7, "naam": "Test",
                "client": self.b64(self.client("webauthn.create", start["challenge"], o.get("origin")))}
        return self.call("/api/passkeys/nieuw", body, {"Origin": o.get("origin") or self.ADRES, "Sec-Fetch-Site": "same-origin"})[0]

    def answer(self, **o):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        challenge = self.call("/api/passkey/vraag", {"host": self.HOST})[1]["challenge"]
        client = self.client("webauthn.get", challenge, o.get("origin"))
        auth = self.auth(o.get("flags", 5), o.get("count", 0), o.get("host"))
        sign = o.get("key", self.key).sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return {"id": self.b64(self.id), "client": self.b64(client), "auth": self.b64(auth), "handtekening": self.b64(sign)}

    def login(self, body):
        self.cookie = ""
        return self.call("/api/passkey/inloggen", body)[0]

    def test_add_login_remove(self):
        self.ready()
        self.assertEqual(self.add("fout wachtwoord"), 403)
        self.assertEqual(self.add(origin="http://gate.voorbeeld.nl"), 400)
        self.assertEqual(self.add(host="nep.voorbeeld.nl"), 400)
        self.assertEqual(self.add(flags=0x41), 400)
        self.assertEqual(self.add(), 200)
        session = self.cookie
        self.assertTrue(self.call("/api/passkey/vraag", {"host": self.HOST})[1]["kan"])
        self.assertFalse(self.call("/api/passkey/vraag", {"host": "192.168.1.2"})[1]["kan"])
        good = self.answer()
        self.assertEqual(self.login(good), 200)
        self.assertTrue(self.call("/api/session")[1]["logged_in"])
        self.assertEqual(self.login(good), 403)  # hetzelfde antwoord nog eens
        self.app.auth.fails.clear()
        for wrong in ({"key": self.other}, {"origin": "https://nep.example"}, {"host": "nep.example"}, {"flags": 1}):
            self.assertEqual(self.login(self.answer(**wrong)), 403, wrong)
            self.assertFalse(self.call("/api/session")[1]["logged_in"])
        self.app.auth.fails.clear()
        self.cookie = session
        self.assertEqual(self.call("/api/passkeys/weg", {"id": self.b64(self.id)})[0], 200)
        self.assertEqual(self.login(self.answer()), 403)

    def test_needs_login_and_home(self):
        self.ready()
        self.cookie = ""
        self.assertEqual(self.call("/api/passkeys/start", {"wachtwoord": self.PW})[0], 401)
        self.assertEqual(self.call("/api/passkeys/lijst", {})[0], 401)
        self.assertEqual(self.call("/api/passkey/inloggen", {}, {"Cf-Ray": "x"})[0], 403)

    def test_limit(self):
        self.ready()
        for _ in range(5):
            self.assertEqual(self.login({}), 403)
        status, result = self.call("/api/passkey/inloggen", {})
        self.assertEqual(status, 403)
        self.assertIn("Te veel", result["error"])


class TfaTest(ServerTest):
    """Tweestapsverificatie: aanzetten, inloggen met code, herstelcode, apparaat onthouden, uitzetten."""
    PW = "proefwachtwoord"

    def code(self):
        from app.tfa import STEP, code_for
        import time
        return code_for(self.secret, int(time.time() // STEP))

    def enable(self):
        self.configure()
        self.secret = self.call("/api/tfa/start", {})[1]["secret"]
        status, result = self.call("/api/tfa/aan", {"code": self.code()})
        self.assertEqual(status, 200)
        self.herstel = result["herstel"]
        self.assertEqual(len(self.herstel), 8)

    def test_rfc_vector(self):
        from app.tfa import code_for
        self.assertEqual(code_for("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59 // 30), "287082")

    def test_wrong_code_does_not_enable(self):
        self.configure()
        self.secret = self.call("/api/tfa/start", {})[1]["secret"]
        self.assertEqual(self.call("/api/tfa/aan", {"code": "000000"})[0], 400)
        self.assertFalse(self.call("/api/session")[1]["tfa"])

    def test_login_needs_code(self):
        self.enable()
        self.assertTrue(self.call("/api/session")[1]["tfa"])
        self.cookie = ""
        status, result = self.call("/api/login", {"password": self.PW})
        self.assertEqual((status, result.get("need2fa")), (401, True))
        self.assertEqual(self.call("/api/login", {"password": self.PW, "code": "123456"})[0], 400)
        # dezelfde code (al gebruikt bij het aanzetten) werkt niet nog een keer
        self.assertEqual(self.call("/api/login", {"password": self.PW, "code": self.code()})[0], 400)
        self.assertEqual(self.call("/api/overview")[0], 401)

    def test_recovery_code_works_once(self):
        self.enable()
        self.cookie = ""
        self.assertEqual(self.call("/api/login", {"password": self.PW, "code": self.herstel[0].upper()})[0], 200)
        self.cookie = ""
        self.assertEqual(self.call("/api/login", {"password": self.PW, "code": self.herstel[0]})[0], 400)
        self.assertEqual(self.call("/api/login", {"password": self.PW, "code": self.herstel[1]})[0], 200)

    def test_remember_device(self):
        self.enable()
        self.cookie = ""
        request = urllib.request.Request(self.url + "/api/login", json.dumps(
            {"password": self.PW, "code": self.herstel[2], "remember": True}).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(request) as r:
            cookies = r.headers.get_all("Set-Cookie")
        self.assertEqual(len(cookies), 2)
        device = [c for c in cookies if c.startswith("gate_d=")][0].split(";")[0]
        self.cookie = ""
        self.assertEqual(self.call("/api/login", {"password": self.PW}, {"Cookie": device})[0], 200)
        self.assertEqual(self.call("/api/login", {"password": self.PW}, {"Cookie": device + "x"})[0], 401)
        # opnieuw aanzetten maakt oude apparaatkoekjes ongeldig
        session = self.cookie
        self.call("/api/tfa/uit", {"password": self.PW, "code": self.herstel[3]})
        self.cookie = session
        self.secret = self.call("/api/tfa/start", {})[1]["secret"]
        self.call("/api/tfa/aan", {"code": self.code()})
        self.cookie = ""
        self.assertEqual(self.call("/api/login", {"password": self.PW}, {"Cookie": device})[0], 401)

    def test_disable_needs_password_and_code(self):
        self.enable()
        self.assertEqual(self.call("/api/tfa/uit", {"password": "fout", "code": self.herstel[0]})[0], 403)
        self.assertEqual(self.call("/api/tfa/uit", {"password": self.PW, "code": "000000"})[0], 403)
        self.assertEqual(self.call("/api/overview")[0], 200)  # niet uitgelogd
        self.assertEqual(self.call("/api/tfa/uit", {"password": self.PW, "code": self.herstel[0]})[0], 200)
        self.cookie = ""
        self.assertEqual(self.call("/api/login", {"password": self.PW})[0], 200)

    def test_unreadable_file_stops(self):
        self.enable()
        Path(self.folder.name, "tfa.json").write_text("kapot")
        with self.assertRaises(SystemExit):
            App(self.folder.name, FakeEngine())

    def test_file_is_private(self):
        self.enable()
        self.assertEqual(os.stat(os.path.join(self.folder.name, "tfa.json")).st_mode & 0o777, 0o600)
        self.assertNotIn(self.herstel[0].replace("-", ""), Path(self.folder.name, "tfa.json").read_text())


class ActionTest(ServerTest):
    def setUp(self):
        super().setUp()
        self.configure()
        for route in D["tunnels"][0]["ingress"][:-1]:
            route.update(service="https://127.0.0.1:443", originRequest={"matchSNItoHost": True})
        D["policies"]["regel-alles"] = {**copy.deepcopy(D["policies"]["regel-fotos"]), "id": "regel-alles"}
        D["apps"].append({"id": "app-alles", "type": "self_hosted", "domain": f"*.{fake.DOMAIN}",
                          "session_duration": "24h", "policies": [copy.deepcopy(D["policies"]["regel-alles"])]})
        SEEN.clear()

    def act(self, action, **body):
        status, result = self.call(f"/api/actions/{action}", body)
        self.assertEqual(status, 200)
        return result

    def routes(self):
        return [r.get("hostname") for r in D["tunnels"][0]["ingress"]]

    def writes(self):
        return [(m, p) for m, p in SEEN if m != "GET" and True]

    def test_unreachable_app_shows_as_problem(self):
        import time as _time
        name = D["hosts"][0]["domain_names"][0]
        self.app.reach.state = {name: {"fails": 1, "since": _time.time()}}
        _, data = self.call("/api/overview")
        self.assertFalse([p for s in data["services"] if s["host"] == name for p in s["problems"] if "reageert niet" in p["text"]])
        self.app.reach.state = {name: {"fails": 2, "since": _time.time()}}
        self.app.collector.clear()
        _, data = self.call("/api/overview")
        found = next(s for s in data["services"] if s["host"] == name)
        self.assertTrue(found["down"])
        self.assertIn("bad", [p["level"] for p in found["problems"]])

    def test_backup_download_and_restore(self):
        status, _ = self.call("/api/settings", {"domain": fake.DOMAIN})
        status, saved = self.call("/api/backup")
        self.assertEqual(status, 200)
        raw = json.dumps(saved)
        self.assertEqual(saved["format"], "gate-backup")
        self.assertEqual(saved["settings"]["domain"], fake.DOMAIN)
        self.assertNotIn("cf_token", raw)
        D["hosts"][:] = []
        result = self.act("restore", backup=saved)
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(D["hosts"]), len(saved["hosts"]))
        refused = self.act("restore", backup={"format": "x"})
        self.assertFalse(refused["ok"])

    def test_add(self):
        result = self.act("add", outside=True, name="nieuw", port="9000", host="", websockets=True)
        self.assertTrue(result["ok"], result)
        name = f"nieuw.{fake.DOMAIN}"
        self.assertEqual(self.routes()[-2:], [name, None])
        self.assertEqual(D["tunnels"][0]["config"]["warp-routing"], {"enabled": False})
        self.assertEqual(D["tunnels"][0]["ingress"][-2]["originRequest"], {"matchSNItoHost": True})
        host = D["hosts"][-1]
        self.assertEqual((host["forward_host"], host["forward_port"], host["certificate_id"]), ("127.0.0.1", 9000, 1))
        self.assertEqual([m for m, _ in self.writes()], ["POST", "POST", "PUT"])

    def test_add_requests_a_certificate_when_none_fits(self):
        D["certs"].clear()
        result = self.act("add", name="nieuw", port="9000", host="")
        self.assertTrue(result["ok"], result)
        self.assertEqual(D["hosts"][-1]["certificate_id"], 77)
        self.assertEqual([t["text"] for t in result["steps"]][:2],
                         ["Certificaat aangevraagd bij Let's Encrypt", "Proxy host aangemaakt"])
        self.assertFalse(self.act("add", name="bin", port="9000", certificate="99")["ok"])  # een gekozen certificaat blijft streng

    def test_containers_without_access_raise_a_warning(self):
        self.app.collector.source = fake.data
        self.call("/api/settings", {"server_ip": "127.0.0.1"})
        result = self.call("/api/overview?refresh=1")[1]
        self.assertEqual([c["name"] for c in result["containers"] if not c["covered"]], ["notities"])
        self.assertIn("Draait zonder toegang. Er is geen reverse proxy ingesteld.", [a["text"] for a in result["attention"]])
        self.assertIn("notities", [a.get("container") for a in result["attention"]])  # de melding hoort bij een container
        self.call("/api/settings", {"ignored": ["notities"]})
        result = self.call("/api/overview?refresh=1")[1]
        self.assertNotIn("notities", [a["title"] for a in result["attention"]])
        self.assertTrue(next(c for c in result["containers"] if c["name"] == "notities")["ignored"])
        self.assertEqual(self.call("/api/settings", {"ignored": ["a b; rm"]})[0], 400)

    def test_new_route_copies_only_routes_that_point_to_gate(self):
        route = {"hostname": f"gate.{fake.DOMAIN}", "service": "https://127.0.0.1:443",
                 "originRequest": {"noTLSVerify": True}}
        D["tunnels"][0]["ingress"].insert(0, route)
        self.assertTrue(self.act("add", outside=True, name="een", port="9000")["ok"])
        self.assertEqual(D["tunnels"][0]["ingress"][-2]["service"], "https://127.0.0.1:443")
        self.assertEqual(D["tunnels"][0]["ingress"][-2]["originRequest"], {"noTLSVerify": True})
        with mock.patch.object(ports, "HTTPS", 8444):  # testopstelling: de bestaande route wijst naar een andere proxy
            self.assertTrue(self.act("add", outside=True, name="twee", port="9001")["ok"])
        added = D["tunnels"][0]["ingress"][-2]
        self.assertEqual((added["service"], added["originRequest"]), ("https://127.0.0.1:8444", {"matchSNItoHost": True}))

    def test_test_certificates_do_not_count_once_testing_is_over(self):
        D["certs"][:] = [{"id": 5, "nice_name": "x (test)", "domain_names": [f"nieuw.{fake.DOMAIN}"],
                          "expires_on": "2099-01-01 00:00:00", "test": True}]
        self.assertTrue(self.act("add", name="nieuw", port="9000")["ok"])
        self.assertEqual(D["hosts"][-1]["certificate_id"], 77)  # een nieuw, echt certificaat
        self.call("/api/settings", {"acme_staging": True})
        D["certs"][:] = [{"id": 5, "nice_name": "x (test)", "domain_names": [f"proef.{fake.DOMAIN}"],
                          "expires_on": "2099-01-01 00:00:00", "test": True}]
        self.assertTrue(self.act("add", name="proef", port="9000")["ok"])
        self.assertEqual(D["hosts"][-1]["certificate_id"], 5)

    def test_add_rolls_back(self):
        FAIL.add(("PUT", "configurations"))
        before = (len(D["hosts"]), len(D["dns"]), self.routes())
        result = self.act("add", outside=True, name="nieuw", port="9000")
        self.assertFalse(result["ok"])
        self.assertIn("proefstoring", result["error"])
        self.assertEqual((len(D["hosts"]), len(D["dns"]), self.routes()), before)

    def test_add_refuses_without_writing(self):
        D["apps"].pop()
        result = self.act("add", outside=True, name="nieuw", port="9000")
        self.assertTrue(result["needs_open"])
        D["dns"].append({"id": "a", "type": "A", "name": f"web.{fake.DOMAIN}", "content": "203.0.113.2"})
        for body in ({"name": "web", "port": "80", "allow_open": True}, {"name": "fotos"},
                     {"name": "a.b", "port": "80"}, {"name": "x", "port": "0"}):
            self.assertFalse(self.act("add", outside=True, **body)["ok"], body)
        self.assertEqual(self.writes(), [])
        self.assertTrue(self.act("add", outside=True, name="nieuw", port="9000", allow_open=True)["ok"])

    def test_add_home_only(self):
        D["apps"].pop()
        name = f"gate.{fake.DOMAIN}"
        before = self.routes()
        result = self.act("add", name="gate", port="8197", emails="a@voorbeeld.nl")
        self.assertTrue(result["ok"], result)
        self.assertEqual([(m, p) for m, p in self.writes()], [("POST", "/api/nginx/proxy-hosts")])
        self.assertEqual(self.routes(), before)
        service = {s["host"]: s for s in self.call("/api/overview")[1]["services"]}[name]
        self.assertEqual((service["where"], service["problems"]), ("home", []))
        self.assertFalse(self.act("add", name="gate", port="8197")["ok"])  # bestaat al

    def test_certificate_choice(self):
        D["certs"].append({"id": 7, "domain_names": [f"*.{fake.DOMAIN}"], "expires_on": "2099-01-01 00:00:00"})
        D["certs"].append({"id": 8, "domain_names": [f"ander.{fake.DOMAIN}"], "expires_on": "2099-01-01 00:00:00"})
        for chosen, outside in (("8", False), ("99", False), ("none", True)):
            self.assertFalse(self.act("add", name="nieuw", port="9000", certificate=chosen, outside=outside)["ok"])
        self.assertEqual(self.writes(), [])
        self.assertTrue(self.act("add", name="een", port="9000", certificate="1")["ok"])
        self.assertEqual(D["hosts"][-1]["certificate_id"], 1)
        self.assertTrue(self.act("add", name="twee", port="9000", certificate="none")["ok"])
        host = D["hosts"][-1]
        self.assertEqual((host["certificate_id"], host["ssl_forced"], host["http2_support"]), (0, False, False))

    def test_add_home_only_warns_when_reachable(self):
        D["apps"].pop()
        D["dns"].append({"id": "w", "type": "A", "name": f"*.{fake.DOMAIN}", "content": "8.8.8.8"})
        result = self.act("add", name="nieuw", port="9000")
        self.assertTrue(result["needs_open"], result)
        D["dns"][-1]["content"] = "192.168.1.5"
        self.assertTrue(self.act("add", name="nieuw", port="9000")["ok"])
        del D["dns"][-1]
        D["tunnels"][0]["ingress"].insert(-1, {"hostname": f"*.{fake.DOMAIN}", "service": "https://127.0.0.1:443"})
        SEEN.clear()
        self.assertTrue(self.act("add", name="ander", port="9000")["needs_open"])
        self.assertEqual(self.writes(), [])

    def test_disable_and_enable(self):
        name, before = f"fotos.{fake.DOMAIN}", copy.deepcopy(D["tunnels"][0]["ingress"])
        self.assertTrue(self.act("disable", host=name)["ok"])
        self.assertNotIn(name, self.routes())
        service = {s["host"]: s for s in self.call("/api/overview")[1]["services"]}[name]
        self.assertEqual((service["where"], service["problems"]), ("off", []))
        self.assertTrue(self.act("enable", host=name)["ok"])
        self.assertCountEqual(D["tunnels"][0]["ingress"], before)
        self.assertIsNone(D["tunnels"][0]["ingress"][-1].get("hostname"))
        self.assertEqual([m for m, _ in self.writes()], ["PUT", "PUT"])

    def test_delete(self):
        name = f"fotos.{fake.DOMAIN}"
        D["dns"].append({"id": "mx", "type": "MX", "name": name, "content": "mail.example.com"})
        self.assertFalse(self.act("delete", host=name, confirm="fout")["ok"])
        self.assertEqual(self.writes(), [])
        self.assertTrue(self.act("delete", host=name, confirm=name, delete_proxy=True)["ok"])
        self.assertNotIn(name, self.routes())
        self.assertEqual([r["id"] for r in D["dns"] if r["name"] == name], ["mx"])
        self.assertFalse([h for h in D["hosts"] if name in h["domain_names"]])

    def test_delete_keeps_shared_host(self):
        name = f"fotos.{fake.DOMAIN}"
        D["hosts"][0]["domain_names"].append("ander.lan")
        self.assertTrue(self.act("delete", host=name, confirm=name, delete_proxy=True)["ok"])
        self.assertTrue([h for h in D["hosts"] if name in h["domain_names"]])

    def login(self, name, action="login", **body):
        host = f"{name}.{fake.DOMAIN}"
        info = {s["host"]: s for s in self.call("/api/overview?refresh=1")[1]["services"]}[host]["login"]
        SEEN.clear()
        return self.act(action, host=host, app_id=body.pop("app_id", info.get("app_id", "")), **body)

    def app_for(self, host):
        return next((a for a in D["apps"] if a["domain"] == host), None)

    def test_login_create(self):
        D["apps"].pop()
        result = self.login("status", emails="A@voorbeeld.nl\nb@voorbeeld.nl", duration="168h")
        self.assertTrue(result["ok"], result)
        app = self.app_for(f"status.{fake.DOMAIN}")
        self.assertEqual(app["session_duration"], "168h")
        self.assertEqual([r["email"]["email"] for r in app["policies"][0]["include"]],
                         ["a@voorbeeld.nl", "b@voorbeeld.nl"])
        self.assertEqual(overview.protection(app["domain"], D["apps"]), "locked")

    def test_login_create_rolls_back(self):
        D["apps"].pop()
        FAIL.add(("POST", "/access/apps"))
        count = len(D["policies"])
        self.assertFalse(self.login("status", emails="a@voorbeeld.nl", duration="24h")["ok"])
        self.assertEqual(len(D["policies"]), count)

    def test_login_edit(self):
        host = f"fotos.{fake.DOMAIN}"
        result = self.login("fotos", emails="nieuw@voorbeeld.nl", duration="730h")
        self.assertTrue(result["ok"], result)
        app = self.app_for(host)
        self.assertEqual((app["session_duration"], app["policies"][0]["include"]),
                         ("730h", [{"email": {"email": "nieuw@voorbeeld.nl"}}]))
        self.assertEqual([m for m, _ in self.writes()], ["PUT", "PUT"])

    def test_login_edit_rolls_back(self):
        before = copy.deepcopy(D["policies"]["regel-fotos"]["include"])
        FAIL.add(("PUT", "/access/apps/"))
        self.assertFalse(self.login("fotos", emails="nieuw@voorbeeld.nl", duration="730h")["ok"])
        self.assertEqual(D["policies"]["regel-fotos"]["include"], before)

    def test_login_refuses_without_writing(self):
        for body in ({"emails": ""}, {"emails": "@voorbeeld.nl"}, {"emails": "*@voorbeeld.nl"},
                     {"emails": "a@voorbeeld.nl", "duration": "1y"},
                     {"emails": "a@voorbeeld.nl", "app_id": "oud"}):
            self.assertFalse(self.login("fotos", **body)["ok"], body)
            self.assertEqual(self.writes(), [])
        self.app_for(f"fotos.{fake.DOMAIN}")["policies"][0]["include"] = [{"everyone": {}}]
        result = self.login("fotos", emails="a@voorbeeld.nl")
        self.assertIn("eigen instellingen", result["error"])
        self.assertEqual(self.writes(), [])

    def test_login_shared(self):
        # status valt onder het algemene scherm
        self.assertFalse(self.login("status", emails="a@voorbeeld.nl")["ok"])
        self.assertEqual(self.writes(), [])
        before = copy.deepcopy(D["apps"][-1])
        self.assertTrue(self.login("status", own=True, emails="a@voorbeeld.nl", duration="24h")["ok"])
        self.assertIn(before, D["apps"])
        self.assertTrue(self.app_for(f"status.{fake.DOMAIN}"))
        # twee schermen met dezelfde regel
        self.app_for(f"films.{fake.DOMAIN}")["policies"] = copy.deepcopy(
            self.app_for(f"fotos.{fake.DOMAIN}")["policies"])
        result = self.login("fotos", emails="b@voorbeeld.nl")
        self.assertIn(f"films.{fake.DOMAIN}", result["error"])
        self.assertEqual(self.writes(), [])
        self.assertTrue(self.login("fotos", emails="b@voorbeeld.nl", shared_ok=True)["ok"])

    def test_unlock(self):
        host = f"fotos.{fake.DOMAIN}"
        self.assertFalse(self.login("fotos", "unlock", confirm="fout")["ok"])
        self.assertFalse(self.login("status", "unlock", confirm=f"status.{fake.DOMAIN}")["ok"])
        self.assertEqual(self.writes(), [])
        self.assertTrue(self.login("fotos", "unlock", confirm=host)["ok"])
        self.assertIsNone(self.app_for(host))
        self.assertIn("regel-fotos", D["policies"])  # niet door Gate gemaakt, dus blijft staan

    def test_add_with_login(self):
        D["apps"].pop()
        host = f"nieuw.{fake.DOMAIN}"
        result = self.act("add", outside=True, name="nieuw", port="9000", emails="a@voorbeeld.nl", duration="24h")
        self.assertTrue(result["ok"], result)
        self.assertTrue(self.writes()[0][1].endswith("/access/policies"))
        self.assertEqual(self.writes()[-1][0], "PUT")
        self.assertTrue(self.app_for(host))

    def test_add_with_login_rolls_back(self):
        D["apps"].pop()
        FAIL.add(("PUT", "configurations"))
        before = (len(D["apps"]), len(D["policies"]), len(D["hosts"]), len(D["dns"]))
        self.assertFalse(self.act("add", outside=True, name="nieuw", port="9000", emails="a@voorbeeld.nl", duration="24h")["ok"])
        self.assertEqual((len(D["apps"]), len(D["policies"]), len(D["hosts"]), len(D["dns"])), before)

    def test_existing_policy(self):
        D["apps"].pop()
        count = len(D["policies"])
        names = [p["name"] for p in self.call("/api/overview")[1]["policies"]]
        self.assertIn("Thuisgebruikers", names)
        self.assertTrue(self.login("status", policy="regel-thuis", duration="24h")["ok"])
        self.assertEqual([m for m, _ in self.writes()], ["POST"])
        self.assertEqual(len(D["policies"]), count)
        self.assertTrue(self.login("status", "unlock", confirm=f"status.{fake.DOMAIN}")["ok"])
        self.assertIn("regel-thuis", D["policies"])
        result = self.act("add", outside=True, name="nieuw", port="9000", policy="regel-thuis", duration="24h")
        self.assertTrue(result["ok"], result)
        D["policies"]["regel-thuis"]["include"] = [{"everyone": {}}]
        SEEN.clear()
        self.assertFalse(self.act("add", outside=True, name="ander", port="9000", policy="regel-thuis",
                                  duration="24h")["ok"])
        self.assertEqual(self.writes(), [])

    def edit(self, name="fotos", **body):
        fields = {"host": f"{name}.{fake.DOMAIN}", "port": "2342", "address": fake.PROXY, "scheme": "http",
                  "websockets": True, "certificate": "", **body}
        return self.act("edit", **fields)

    def test_edit(self):
        D["hosts"][0]["forward_scheme"] = "http"
        D["hosts"][0]["advanced_config"] = "blijft"
        self.assertTrue(self.edit()["ok"])
        self.assertEqual(self.writes(), [])
        self.assertTrue(self.edit(port="3000")["ok"])
        self.assertEqual((D["hosts"][0]["forward_port"], D["hosts"][0]["advanced_config"]), (3000, "blijft"))
        for body in ({"port": "0"}, {"certificate": "none"}, {"certificate": "55"}, {"address": "a b"}):
            SEEN.clear()
            self.assertFalse(self.edit(**body)["ok"], body)
            self.assertEqual(self.writes(), [])
        D["hosts"][0]["domain_names"].append("ander.lan")
        self.assertFalse(self.edit(port="3001")["ok"])
        self.assertTrue(self.edit(port="3001", shared_ok=True)["ok"])

    def test_stop_and_resume(self):
        wild = f"*.{fake.DOMAIN}"
        D["tunnels"][0]["ingress"].insert(-1, {"hostname": wild, "service": "https://127.0.0.1:443"})
        D["tunnels"][0]["ingress"].insert(0, {"hostname": "elders.example.com", "service": "http://x:1"})
        before = copy.deepcopy(D["tunnels"][0]["ingress"])
        self.assertFalse(self.act("stop", confirm="nee")["ok"])
        self.assertEqual(self.writes(), [])
        result = self.act("stop", confirm="STOP")
        self.assertTrue(result["ok"], result)
        self.assertEqual(self.routes(), ["elders.example.com", None])
        self.assertTrue(self.act("stop", confirm="stop")["ok"])  # tweede keer wist niets
        self.assertEqual(self.call("/api/overview?refresh=1")[1]["stopped"], 6)
        result = self.act("resume", allow_open=True)
        self.assertTrue(result["ok"], result)
        self.assertEqual(D["tunnels"][0]["ingress"], before)
        self.assertFalse(self.act("resume")["ok"])

    def test_resume_asks_when_open(self):
        D["apps"].pop()
        self.assertTrue(self.act("stop", confirm="stop")["ok"])
        SEEN.clear()
        self.assertTrue(self.act("resume")["needs_open"])
        self.assertEqual(self.writes(), [])

    def test_single_service_after_stop(self):
        name = f"fotos.{fake.DOMAIN}"
        self.assertTrue(self.act("stop", confirm="stop")["ok"])
        self.assertTrue(self.act("enable", host=name)["ok"])
        self.assertTrue(self.act("disable", host=name)["ok"])
        self.assertTrue(self.act("resume", allow_open=True)["ok"])
        self.assertNotIn(name, self.routes())  # los uitgezet blijft uit

    def test_check_and_log(self):
        old, check.PROXY_PORTS = check.PROXY_PORTS, {"https": 1, "http": 1}
        try:
            D["hosts"][0].update(forward_host="127.0.0.1", forward_port=urlsplit(self.fake_url).port,
                                 forward_scheme="http")
            D["dns"].clear()
            result = self.act("check", host=f"fotos.{fake.DOMAIN}")
            self.assertTrue(result["ok"], result)
            text = " ".join(s["text"] for s in result["steps"])
            self.assertIn("De app op 127.0.0.1", text)
            self.assertIn("luistert niets", text)
            self.assertIn("geen DNS-record", text)
            self.assertEqual(self.writes(), [])
        finally:
            check.PROXY_PORTS = old
        self.assertEqual(self.call("/api/log")[1]["items"], [])
        self.act("revoke", email="jij@voorbeeld.nl")
        self.act("delete", host=f"fotos.{fake.DOMAIN}", confirm="fout")
        items = self.call("/api/log")[1]["items"]
        self.assertEqual([(i["title"], i["ok"]) for i in items],
                         [("Dienst verwijderd", False), ("Sessies ingetrokken", True)])
        self.assertNotIn("x" * 40, json.dumps(items))

    def test_stale_overview_returns_at_once_and_updates(self):
        collector = self.app.collector
        self.assertNotIn("updating", collector.get())
        collector.cache["time"] -= 120
        D["tunnels"][0]["name"] = "Nieuw"
        old = collector.get()
        self.assertTrue(old["updating"])
        self.assertNotEqual(old["tunnels"][0]["name"], "Nieuw")
        new = collector.update()
        self.assertNotIn("updating", new)
        self.assertEqual(collector.get()["tunnels"][0]["name"], "Nieuw")
        collector.clear()
        self.assertNotIn("updating", collector.get())

    def test_revoke(self):
        self.assertTrue(self.act("revoke", email="jij@voorbeeld.nl")["ok"])
        self.assertTrue(self.writes()[0][1].endswith("/access/organizations/revoke_user"))


# De servertests niet nog eens draaien via de subklasse.
for _name in [n for n in vars(ServerTest) if n.startswith("test_")]:
    setattr(ActionTest, _name, None)



class NotifyTest(unittest.TestCase):
    tearDown, call, configure = ServerTest.tearDown, ServerTest.call, ServerTest.configure

    def setUp(self):
        ServerTest.setUp(self)
        self.configure()
        self.sent = []
        self.app.push.subs = [{"endpoint": "x"}]
        self.app.push.send = lambda title, text, only=None: self.sent.append(text) or 1
        self.now = 1_800_000_000

    def round(self, later=INTERVAL):
        self.now += later
        self.app.collector.clear()
        return self.app.notifier.check(self.now)

    def test_conditions_and_logins(self):
        first = self.round()
        self.assertEqual([t for t in first if "inlog" in t.lower()], [])  # oude pogingen niet melden
        second = self.round()
        self.assertTrue(any("zonder beveiliging" in t for t in second), second)
        self.assertEqual(self.round(), [])  # niet herhalen
        D["logins"].insert(0, {"created_at": "2027-01-01T10:00:00Z", "user_email": "vreemd@example.com",
                               "app_domain": f"fotos.{fake.DOMAIN}", "allowed": False, "action": "login",
                               "ip_address": "203.0.113.9"})
        D["logins"].insert(0, {**D["logins"][0], "created_at": "2027-01-01T10:01:00Z", "allowed": True})
        third = self.round()
        self.assertEqual(len(third), 1, third)
        self.assertIn("Geweigerde inlog: vreemd@example.com", third[0])

    def test_unreachable_app_is_pushed_once(self):
        import time as _time
        self.app.notifier.set_types({"open": False})
        self.round()
        name = D["hosts"][0]["domain_names"][0]
        self.app.reach.state = {name: {"fails": 2, "since": _time.time()}}
        self.app.collector.clear()
        texts = self.round()
        self.assertTrue(any(f"{name} reageert niet meer" in t for t in texts), texts)
        self.assertEqual(self.round(), [])

    def test_tunnel_waits_and_retries(self):
        self.app.notifier.set_types({"open": False})
        self.round()
        D["tunnels"][0]["status"] = "down"
        self.assertEqual(self.round(), [])
        self.app.push.send = lambda *a, **k: 0  # versturen mislukt
        self.assertEqual(self.round(), [])
        self.assertEqual(self.round(), [])
        self.app.push.send = lambda title, text, only=None: 1
        self.assertTrue(any("niet verbonden" in t for t in self.round()))

    def test_quiet_without_devices(self):
        self.app.push.subs = []
        SEEN.clear()
        self.assertEqual(self.round(), [])
        self.assertEqual(SEEN, [])

    def test_routes(self):
        status, info = self.call("/api/push")[:2]
        self.assertEqual((status, info["types"]["success"], info["types"]["denied"]), (200, False, True))
        self.assertEqual(self.call("/api/push/types", {"types": {"success": True}})[0], 200)
        self.assertTrue(self.call("/api/push")[1]["types"]["success"])
        self.assertEqual(self.call("/api/push/subscribe", {"subscription": {"endpoint": "http://x"}})[0], 400)


class PushTest(unittest.TestCase):
    def test_rfc8291_example(self):
        private = ec.derive_private_key(int.from_bytes(unb64("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"), "big"), ec.SECP256R1())
        body = encrypt(b"When I grow up, I want to be a watermelon",
                       "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
                       "BTBZMqHH6r4Tts7J_aSIgg", unb64("DGv6ra1nlYgDCS1FRnbzlw"), private)
        self.assertEqual(b64(body), "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN")

    def test_only_known_services(self):
        keys = {"p256dh": "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4", "auth": "BTBZMqHH6r4Tts7J_aSIgg"}
        self.assertTrue(check_subscription({"endpoint": "https://web.push.apple.com/x", "keys": keys}))
        for bad in ("http://web.push.apple.com/x", "https://192.168.1.1/x", "https://evilpush.apple.com.example/x",
                    "https://web.push.apple.com:8443/x"):
            with self.assertRaises(ValueError, msg=bad):
                check_subscription({"endpoint": bad, "keys": keys})

class ImageTest(unittest.TestCase):
    def test_copied_files_are_not_ignored(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "Dockerfile")) as f:
            copied = [word for line in f if line.startswith("COPY ") for word in line.split()[1:-1]]
        with open(os.path.join(root, ".dockerignore")) as f:
            allowed = {line.strip().removeprefix("!").removesuffix("/**") for line in f if line.startswith("!")}
        self.assertEqual([name for name in copied if name not in allowed], [])


if __name__ == "__main__":
    unittest.main()
