"""Kleine webserver zonder externe pakketten."""
import ipaddress, json, logging, os, signal, sys, threading, time
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from . import backup
from .actions import Actions, Paused
from .auth import Auth, AuthError, NeedCode, SESSION_SECONDS
from .collect import Collector
from .config import Config
from .engine import Engine
from .journal import Journal
from .notify import Notifier
from .push import Push
from .reach import Reach
from .passkey import Passkeys
from .tfa import DEVICE_DAYS, Tfa

log = logging.getLogger("gate")
STATIC = os.path.join(os.path.dirname(__file__), "static")
try:
    with open(os.path.join(os.path.dirname(__file__), "..", "VERSIE"), encoding="utf-8") as f:
        VERSION = f.read().strip()
except OSError:
    VERSION = "onbekend"
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".css": "text/css; charset=utf-8", ".png": "image/png", ".svg": "image/svg+xml",
         ".json": "application/manifest+json"}
FILES = {"/": "index.html", **{f"/{n}": n for n in (
    "app.js", "core.js", "store.js", "actions.js", "pages.js", "service.js", "settings.js", "theme.js", "qr.js", "passkey-ui.js", "sw.js",
    "theme.css", "style.css", "logo.svg", "icon.png", "apple-touch-icon.png", "manifest.json")}}


class App:
    def __init__(self, data_dir, engine=None):
        os.makedirs(data_dir, exist_ok=True)
        self.config = Config(os.path.join(data_dir, "config.json"))
        self.tfa = Tfa(os.path.join(data_dir, "tfa.json"))
        self.passkeys = Passkeys(os.path.join(data_dir, "passkeys.json"))
        self.auth = Auth(os.path.join(data_dir, "auth.json"), self.tfa)
        paused = Paused(os.path.join(data_dir, "uitgezet.json"))
        stops = Paused(os.path.join(data_dir, "noodstop.json"))
        self.journal = Journal(os.path.join(data_dir, "logboek.json"))
        self.engine = engine or Engine(data_dir)
        self.collector = Collector(self.config, paused, stops, self.engine)
        self.reach = self.collector.reach = Reach(self.engine)
        self.actions = Actions(self.config, paused, stops, self.journal, self.engine)
        self.push = Push(os.path.join(data_dir, "push.json"))
        self.notifier = Notifier(os.path.join(data_dir, "meldingen.json"), self.config, self.collector, self.push)

    def merge_certs(self):
        """Op de achtergrond: één wildcardcertificaat voor alle hosts in het domein, en terughalen wat ontbreekt."""
        try:
            done = self.engine.merge_certs(self.config.get())
            if done:
                log.info("Certificaten bijgewerkt: %s", ", ".join(done))
                self.collector.clear()
        except Exception:
            log.exception("Certificaten bijwerken mislukt")

    def replace_test_certs(self):
        """Op de achtergrond: testcertificaten door echte vervangen, nadat het testen klaar is."""
        try:
            done = self.engine.replace_test_certs(self.config.get())
            if done:
                log.info("Testcertificaten vervangen: %s", ", ".join(done))
                self.collector.clear()
        except Exception:
            log.exception("Testcertificaten vervangen mislukt")



def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        timeout = 30

        def log_message(self, *args):
            pass

        def cookie(self, name):
            try:
                morsel = SimpleCookie(self.headers.get("Cookie", "")).get(name)
            except CookieError:
                return None
            return morsel.value if morsel else None

        def send(self, status, body, content_type="application/json", cookie=None, headers=None, device=None):
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'; "
                             "base-uri 'none'; form-action 'self'; object-src 'none'")
            if cookie is not None:
                self.set_cookie("gate", cookie, SESSION_SECONDS)
            if device is not None:
                self.set_cookie("gate_d", device, DEVICE_DAYS * 86400)
            self.end_headers()
            self.wfile.write(body)

        def set_cookie(self, name, value, age):
            """Een lege waarde verwijdert de cookie."""
            secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
            self.send_header("Set-Cookie", f"{name}={value}; Path=/; Max-Age={age if value else 0}; "
                             f"HttpOnly; SameSite=Strict{secure}")

        def client(self):
            # Een proxyregel alleen vertrouwen als het verzoek van het eigen netwerk komt.
            return self.headers.get("X-Real-IP") or self.client_address[0]

        def private(self, address):
            try:
                ip = ipaddress.ip_address(address.strip())
            except ValueError:
                return False
            return ip.is_private or ip.is_loopback or ip in ipaddress.ip_network("100.64.0.0/10")

        def from_internet(self):
            """Via Cloudflare of vanaf een openbaar adres: Gate is alleen voor thuis."""
            if self.headers.get("Cf-Connecting-Ip") or self.headers.get("Cf-Ray"):
                return True
            chain = [self.client_address[0]]
            for header in ("X-Forwarded-For", "X-Real-IP"):
                chain += [p for p in (self.headers.get(header) or "").split(",") if p.strip()]
            return not all(self.private(address) for address in chain)

        def direct(self):
            """Rechtstreeks op het IP-adres, dus niet via een proxy."""
            return not (self.headers.get("X-Forwarded-For") or self.headers.get("X-Real-IP"))

        def do_GET(self):
            parts = urlsplit(self.path)
            path = parts.path
            try:
                if path == "/api/health":
                    return self.send(200, {"ok": True})
                if self.from_internet():
                    return self.send(403, {"error": "Gate is alleen via het lokale netwerk bereikbaar."})
                if path in FILES:
                    name = FILES[path]
                    with open(os.path.join(STATIC, name), "rb") as f:
                        return self.send(200, f.read(), TYPES[os.path.splitext(name)[1]])
                logged_in = app.auth.check(self.cookie("gate"))
                if path == "/api/session":
                    return self.send(200, {"logged_in": logged_in, "configured": app.auth.configured,
                                           "can_setup": not app.auth.configured and self.direct(),
                                           "tfa": app.tfa.enabled if logged_in else None,
                                           "version": VERSION})
                if path not in ("/api/overview", "/api/settings", "/api/log", "/api/push", "/api/backup"):
                    return self.send(404, {"error": "Niet gevonden"})
                if not logged_in:
                    return self.send(401, {"error": "Log eerst in."})
                if path == "/api/settings":
                    return self.send(200, app.config.public())
                if path == "/api/log":
                    return self.send(200, {"items": app.journal.items()})
                if path == "/api/backup":
                    day = time.strftime("%Y-%m-%d")
                    return self.send(200, json.dumps(backup.make(VERSION, app.config, app.engine), indent=1).encode(),
                                     headers={"Content-Disposition": f'attachment; filename="gate-back-up-{day}.json"'})
                if path == "/api/push":
                    return self.send(200, {"key": app.push.public_key, "devices": len(app.push.subs),
                                           "types": app.notifier.types()})
                self.send(200, app.collector.get(refresh=parts.query == "refresh=1"))
            except ConnectionError:
                pass  # de browser sloot de verbinding voordat het antwoord binnen was
            except Exception:
                log.exception("Fout bij %s", path)
                self.send(500, {"error": "Er ging iets mis. Kijk in de logboeken van de container."})

        def do_POST(self):
            path = urlsplit(self.path).path
            if self.from_internet():
                return self.send(403, {"error": "Gate is alleen via het lokale netwerk bereikbaar."})
            # Weert verzoeken die een andere website namens jou probeert te sturen.
            origin = self.headers.get("Origin")
            if (self.headers.get_content_type() != "application/json"
                    or self.headers.get("Sec-Fetch-Site") not in (None, "same-origin")
                    or (origin and not self.headers.get("Sec-Fetch-Site")
                        and urlsplit(origin).netloc != self.headers.get("Host"))):
                return self.send(403, {"error": "Verzoek geweigerd"})
            try:
                length = int(self.headers.get("Content-Length", 0))
                if not 0 < length <= (300_000 if path == "/api/actions/restore" else 10_000):
                    raise ValueError("Ongeldig verzoek.")
                body = json.loads(self.rfile.read(length))
                if not isinstance(body, dict):
                    raise ValueError("Ongeldig verzoek.")
                if path == "/api/setup":
                    if not self.direct():
                        return self.send(403, {"error": "Stel het wachtwoord in via het IP-adres van de server."})
                    token = app.auth.setup(body.get("password"))
                    app.passkeys.clear()  # een nieuw wachtwoord na een reset: oude passkeys vervallen
                    return self.send(200, {"ok": True}, cookie=token)
                if path == "/api/login":
                    code = body.get("code")
                    try:
                        token = app.auth.login(body.get("password"), self.client(),
                                               code if isinstance(code, str) else None, self.cookie("gate_d"))
                    except NeedCode as e:
                        return self.send(401, {"error": str(e), "need2fa": True})
                    device = app.tfa.device_cookie() if code and body.get("remember") is True and app.tfa.enabled else None
                    return self.send(200, {"ok": True}, cookie=token, device=device)
                if path == "/api/passkey/vraag":
                    return self.send(200, {"challenge": app.passkeys.challenge(), "kan": app.passkeys.has(body.get("host"))})
                if path == "/api/passkey/inloggen":
                    try:
                        return self.send(200, {"ok": True}, cookie=app.auth.login_passkey(app.passkeys, body, self.client()))
                    except AuthError as e:
                        return self.send(403, {"error": str(e)})
                if not app.auth.check(self.cookie("gate")):
                    return self.send(401, {"error": "Log eerst in."})
                if path == "/api/passkeys/lijst":
                    return self.send(200, {"lijst": app.passkeys.list()})
                if path == "/api/passkeys/start":
                    try:
                        app.auth.verify(body.get("wachtwoord"), self.client())
                    except AuthError as e:
                        return self.send(403, {"error": str(e)})  # geen 401: de pagina zou uitloggen
                    return self.send(200, app.passkeys.start("Gate"))
                if path == "/api/passkeys/nieuw":
                    app.passkeys.add(body, self.headers.get("Origin"))
                    return self.send(200, {"ok": True})
                if path == "/api/passkeys/weg":
                    app.passkeys.remove(body.get("id"))
                    return self.send(200, {"ok": True})
                if path == "/api/certificates/download":
                    try:
                        app.auth.verify(body.get("password"), self.client())  # er zit een geheime sleutel in
                    except AuthError as e:
                        return self.send(403, {"error": str(e)})  # geen 401: de pagina zou uitloggen
                    found = app.engine.certs.bundle(body.get("id"))
                    if found is None:
                        return self.send(404, {"error": "Dit certificaat bestaat niet meer."})
                    app.journal.add("Certificaat gedownload", found[0], True, [])
                    return self.send(200, found[1], "application/zip",
                                     headers={"Content-Disposition": f'attachment; filename="certificaat-{found[0]}.zip"'})
                if path == "/api/logout":
                    app.auth.logout(self.cookie("gate"))
                    return self.send(200, {"ok": True}, cookie="")
                if path == "/api/tfa/start":
                    secret = app.tfa.start()
                    return self.send(200, {"secret": secret})
                if path == "/api/tfa/aan":
                    codes = app.tfa.enable(body.get("code"))
                    if codes is None:
                        return self.send(400, {"error": "De code klopt niet. Probeer de nieuwe code."})
                    return self.send(200, {"ok": True, "herstel": codes})
                if path == "/api/tfa/uit":
                    if not app.tfa.enabled:
                        return self.send(409, {"error": "Tweestapsverificatie staat niet aan."})
                    try:
                        app.auth.confirm(body.get("password"), body.get("code"), self.client())
                    except AuthError as e:
                        return self.send(403, {"error": str(e)})  # geen 401: de pagina zou uitloggen
                    app.tfa.disable()
                    return self.send(200, {"ok": True}, device="")
                if path == "/api/password":
                    token = app.auth.change(body.get("old"), body.get("new"), self.client())
                    return self.send(200, {"ok": True}, cookie=token)
                if path.startswith("/api/actions/"):
                    action = app.actions.table.get(path.removeprefix("/api/actions/"))
                    if action is None:
                        return self.send(404, {"error": "Niet gevonden"})
                    try:
                        result = action(body)
                        if result.get("ok") and path.endswith("/restore"):
                            threading.Thread(target=app.merge_certs, daemon=True).start()
                        return self.send(200, result)
                    finally:
                        if not path.endswith("/check"):  # controleren wijzigt niets
                            app.collector.clear()
                if path == "/api/push/subscribe":
                    app.push.subscribe(body.get("subscription"))
                    return self.send(200, {"ok": True})
                if path == "/api/push/unsubscribe":
                    app.push.unsubscribe(body.get("endpoint"))
                    return self.send(200, {"ok": True})
                if path == "/api/push/test":
                    if not app.push.send("Gate", "Testmelding. Pushmeldingen werken.", only=str(body.get("endpoint"))):
                        return self.send(502, {"error": "Versturen is niet gelukt. Controleer of de server internet heeft."})
                    return self.send(200, {"ok": True})
                if path == "/api/push/types":
                    app.notifier.set_types(body.get("types"))
                    return self.send(200, {"ok": True})
                if path != "/api/settings":
                    return self.send(404, {"error": "Niet gevonden"})
                was_test = app.config.get()["acme_staging"]
                app.config.update(body)
                if was_test and not app.config.get()["acme_staging"]:
                    threading.Thread(target=app.replace_test_certs, daemon=True).start()
                else:
                    threading.Thread(target=app.merge_certs, daemon=True).start()
                app.collector.clear()
                return self.send(200, app.config.public())
            except (json.JSONDecodeError, UnicodeDecodeError):
                return self.send(400, {"error": "Ongeldig verzoek."})
            except ValueError as e:
                return self.send(400, {"error": str(e)})
            except ConnectionError:
                pass
            except OSError:
                log.exception("Opslaan mislukt")
                return self.send(500, {"error": "Opslaan mislukt. Controleer de rechten op de datamap."})
            except Exception:
                log.exception("Fout bij %s", path)
                self.send(500, {"error": "Er ging iets mis. Controleer het overzicht en de logboeken."})

    return Handler


def renew_loop(app):
    """Eén keer per dag controleren of certificaten vernieuwd moeten worden. Ontbreekt er een, dan elk uur."""
    while True:
        app.merge_certs()
        try:
            if app.engine.certs.renew(app.config.get()):
                app.engine.reload()
                log.info("Certificaten vernieuwd")
        except Exception:
            log.exception("Certificaten vernieuwen mislukt")
        time.sleep(3600 if app.engine.missing_certs() else 86400)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    app = App(os.environ.get("DATA_DIR", "/data"))
    app.engine.start()
    threading.Thread(target=app.notifier.run, daemon=True).start()
    threading.Thread(target=app.reach.run, daemon=True).start()
    threading.Thread(target=renew_loop, args=(app,), daemon=True).start()
    port = int(os.environ.get("PORT", 8080))
    server = ThreadingHTTPServer(("0.0.0.0", port), make_handler(app))
    # Als hoofdproces in de container negeert Python SIGTERM, en breekt Docker alles na 10 seconden hard af.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    log.info("Gate draait op poort %s", port)
    try:
        server.serve_forever()
    finally:
        app.engine.stop()
        log.info("Gate is gestopt")


if __name__ == "__main__":
    main()
