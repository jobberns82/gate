"""Kijkt elke minuut of de apps achter de proxy hosts echt antwoorden. Alleen lezen, wijzigt niets."""
import http.client, logging, time
from concurrent.futures import ThreadPoolExecutor

from . import check

log = logging.getLogger("gate")
INTERVAL = 60
FAILS = 2  # pas "niet bereikbaar" na twee mislukte rondes achter elkaar, tegen een kort haperen


def alive(scheme, address, port):
    """True als de app een antwoord geeft, anders de reden. Een 502, 503 of 504 komt van een tussenstation en telt als niet bereikbaar."""
    try:
        status = check.probe(scheme, str(address), int(port))
    except TimeoutError:
        return f"geen antwoord binnen {check.TIMEOUT} seconden"
    except ConnectionRefusedError:
        return "verbinding geweigerd"
    except (OSError, ValueError, http.client.HTTPException) as error:
        return f"{type(error).__name__}"
    return True if status not in (502, 503, 504) else f"code {status}"


class Reach:
    def __init__(self, engine, probe=alive):
        self.engine, self.probe = engine, probe
        self.state = {}  # naam -> {"fails": n, "since": tijd van de eerste mislukking}

    def targets(self):
        found = {}
        for host in self.engine.export():
            if host.get("enabled") is False or (host.get("kind") or "proxy") != "proxy":
                continue
            found[host["domain_names"][0]] = (host.get("forward_scheme") or "http", host["forward_host"], host["forward_port"])
        return found

    def round(self, now=None):
        now = now or time.time()
        targets = self.targets()
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = dict(zip(targets, pool.map(lambda t: self.probe(*t), targets.values())))
        new = {}
        for name, ok in results.items():
            old = self.state.get(name, {})
            new[name] = {"fails": 0, "since": None} if ok is True else {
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
                self.round()
            except Exception:
                log.exception("Bereikbaarheidscheck mislukt")
            time.sleep(INTERVAL)
