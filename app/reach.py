"""Kijkt elke minuut of de diensten via Gate antwoorden. Alleen lezen, wijzigt niets.

De controle loopt via de eigen Nginx in de container, dus precies de weg die een bezoeker neemt.
Zo meldt Gate alleen wat ook echt misgaat, en geen verschil tussen de controle en de proxy.
"""
import http.client, logging, ssl, time
from concurrent.futures import ThreadPoolExecutor

from . import check

log = logging.getLogger("gate")
INTERVAL = 60
FAILS = 2  # pas "niet bereikbaar" na twee mislukte rondes achter elkaar, tegen een kort haperen
LOCAL = "127.0.0.1"  # Nginx luistert in de container altijd op 80 en 443
REASONS = {502: "geen verbinding met de app", 503: "de app is tijdelijk niet beschikbaar",
           504: "de app antwoordt niet op tijd"}


def alive(name, secure):
    """True als de dienst via Gate antwoordt, anders de reden in gewone taal."""
    try:
        status = check.probe("https" if secure else "http", LOCAL, 443 if secure else 80, name)
    except TimeoutError:
        return f"geen antwoord binnen {check.TIMEOUT} seconden"
    except ConnectionRefusedError:
        return "de reverse proxy van Gate reageert niet"
    except (OSError, ValueError, ssl.SSLError, http.client.HTTPException):
        return "geen geldig antwoord"
    return REASONS.get(status, True)


class Reach:
    def __init__(self, engine, probe=alive):
        self.engine, self.probe = engine, probe
        self.state = {}  # naam -> {"fails": n, "since": eerste mislukking, "why": reden}

    def targets(self):
        """Per actieve proxy host: de naam en of Nginx er https voor aanbiedt."""
        found = {}
        for host in self.engine.export():
            if host.get("enabled") is False or (host.get("kind") or "proxy") != "proxy":
                continue
            number = host.get("certificate_id")
            found[host["domain_names"][0]] = bool(number and self.engine.certs.path(number))
        return found

    def round(self, now=None):
        if not self.engine.healthy():  # Nginx draait niet: dat meldt het overzicht al, per dienst zegt het niets
            self.state = {}
            return
        now = now or time.time()
        targets = self.targets()
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = dict(zip(targets, pool.map(lambda item: self.probe(*item), targets.items())))
        new = {}
        for name, ok in results.items():
            old = self.state.get(name, {})
            new[name] = {"fails": 0, "since": None, "why": None} if ok is True else {
                "fails": old.get("fails", 0) + 1, "since": old.get("since") or now,
                "why": ok if isinstance(ok, str) else None}
        self.state = new  # wat niet meer bestaat, verdwijnt vanzelf

    def down(self, name):
        """Tijdstip waarop de dienst voor het eerst niet reageerde, of None als alles in orde of onbekend is."""
        found = self.state.get(name)
        return found["since"] if found and found["fails"] >= FAILS else None

    def reason(self, name):
        return (self.state.get(name) or {}).get("why")

    def run(self):
        while True:
            try:
                self.engine.retry()
                self.round()
            except Exception:
                log.exception("Bereikbaarheidscheck mislukt")
            time.sleep(INTERVAL)
