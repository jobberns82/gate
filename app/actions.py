"""Wijzigingen in NPM, DNS en de tunnel. Elke actie leest eerst alles vers uit.

Volgorde: bij openzetten komt de tunnelroute als laatste, bij sluiten als eerste.
"""
import copy, json, logging, os, re, threading
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .auth import write_private
from .clients import ApiError, Cloudflare, Npm
from .overview import best_match, certificates, in_domain, protection

log = logging.getLogger("gate")


class Paused:
    """Bewaart de routes van uitgezette diensten, zodat ze precies zo terug kunnen."""
    def __init__(self, path):
        self.path = path
        self.data = {}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.data = json.load(f)

    def names(self):
        return set(self.data)

    def get(self, name):
        return self.data.get(name)

    def set(self, name, value):
        data = {**self.data}
        if value is None:
            data.pop(name, None)
        else:
            data[name] = value
        write_private(self.path, data)
        self.data = data


class Stop(Exception):
    def __init__(self, message, needs_open=False):
        super().__init__(message)
        self.needs_open = needs_open


class Run:
    """Houdt de stappen bij en weet hoe ze terug te draaien zijn."""
    def __init__(self):
        self.steps, self.undo = [], []

    def do(self, text, work, undo=None, undo_first=False):
        # undo_first: ook terugdraaien als onduidelijk is of de stap gelukt is.
        if undo and undo_first:
            self.undo.append((text, undo))
        try:
            result = work()
        except Exception:
            self.steps.append({"text": text, "state": "failed"})
            raise
        self.steps.append({"text": text, "state": "ok"})
        if undo and not undo_first:
            self.undo.append((text, lambda: undo(result)))
        return result

    def note(self, text, state="skipped"):
        self.steps.append({"text": text, "state": state})

    def rollback(self):
        for text, undo in reversed(self.undo):
            try:
                undo()
                self.note(f"Teruggedraaid: {text}", "undone")
            except Exception:
                log.exception("Terugdraaien mislukt: %s", text)
                self.note(f"Terugdraaien mislukt: {text}. Controleer dit zelf.", "failed")


def insert_rules(ingress, name, rules):
    """Vóór de vangnetregel en vóór een wildcard die deze naam ook zou pakken."""
    for index, rule in enumerate(ingress):
        host = (rule.get("hostname") or "").lower()
        if not host or ("*" in host and best_match(name, {host})):
            return ingress[:index] + rules + ingress[index:]
    raise Stop("De tunnel heeft geen vangnetregel. Controleer de tunnel in Cloudflare.")


def named(ingress, name):
    return [r for r in ingress if (r.get("hostname") or "").lower() == name]


class World:
    """Een verse momentopname van Cloudflare en NPM."""
    def __init__(self, cfg):
        if cfg["demo"]:
            raise Stop("In de demostand wordt niets gewijzigd.")
        if not all(cfg[k] for k in ("domain", "cf_token", "npm_url", "npm_email", "npm_password")):
            raise Stop("Vul eerst alle koppelingen in bij Instellingen.")
        self.domain = cfg["domain"]
        self.npm_ip = urlsplit(cfg["npm_url"]).hostname
        self.cf = Cloudflare(cfg["cf_token"])
        self.npm = Npm(cfg["npm_url"], cfg["npm_email"], cfg["npm_password"])
        self.zone, self.account = self.cf.zone(self.domain)
        self.tunnels = self.cf.tunnels(self.account)
        self.dns = self.cf.dns_records(self.zone)
        self.hosts, self.certs = self.npm.read()

    def records(self, name):
        return [r for r in self.dns if r["name"].lower() == name]

    def proxies(self, name):
        return [h for h in self.hosts if name in [d.lower() for d in h.get("domain_names") or []]]

    def routed(self, name):
        return [t for t in self.tunnels if named(t["ingress"] or [], name)]

    def change_routes(self, tunnel, change):
        """Leest de configuratie vlak voor het opslaan, en laat alle andere instellingen staan."""
        config = self.cf.tunnel_config(self.account, tunnel)
        if config is None:
            raise Stop("Deze tunnel wordt met een configuratiebestand beheerd. Gate kan hem niet wijzigen.")
        new = copy.deepcopy(config)
        new["ingress"] = change(new.get("ingress") or [])
        if new != config:
            self.cf.put_tunnel_config(self.account, tunnel, new)

    def require_lock(self, name, allow_open):
        level = protection(name, self.cf.access_apps(self.account))
        if level != "locked" and not allow_open:
            why = {"none": "Er staat geen Cloudflare-inlogscherm voor", "open": "Het inlogscherm laat iedereen door bij",
                   "partly": "Het inlogscherm heeft een uitzondering bij",
                   "unknown": "Gate kan het inlogscherm niet beoordelen van"}[level]
            raise Stop(f"{why} {name}. Er is niets gewijzigd.", needs_open=True)

    def dns_plan(self, name, tunnel):
        """True als er een record gemaakt moet worden. Andere records worden nooit overschreven."""
        records = self.records(name)
        target = f"{tunnel}.cfargotunnel.com"
        if not records:
            return True
        if len(records) == 1 and records[0].get("type") == "CNAME" and records[0].get("proxied") \
                and records[0].get("content", "").lower() == target:
            return False
        raise Stop(f"Voor {name} bestaat al een ander DNS-record. Pas of verwijder dat eerst in Cloudflare.")

    def add_dns(self, run, name, tunnel):
        if self.dns_plan(name, tunnel):
            run.do("DNS-record aangemaakt",
                   lambda: self.cf.create_dns(self.zone, name, f"{tunnel}.cfargotunnel.com"),
                   lambda record: self.cf.delete_dns(self.zone, record))
        else:
            run.note("DNS-record stond al goed", "ok")

    def add_route(self, run, name, tunnel, rules):
        def put(ingress):
            if named(ingress, name):
                raise Stop("Deze route bestaat inmiddels al.")
            return insert_rules(ingress, name, rules)

        def add():
            try:
                self.change_routes(tunnel, put)
            except Stop:
                run.undo = [u for u in run.undo if u[0] != "Tunnelroute toegevoegd"]
                raise

        run.do("Tunnelroute toegevoegd", add,
               lambda: self.change_routes(tunnel, lambda i: [r for r in i if r not in rules]), undo_first=True)


class Actions:
    def __init__(self, config, paused):
        self.config, self.paused = config, paused
        self.lock = threading.Lock()
        self.table = {name: self._wrap(getattr(self, name)) for name in ("add", "enable", "disable", "delete", "revoke")}

    def _wrap(self, action):
        def call(body):
            if not self.lock.acquire(blocking=False):
                return {"ok": False, "steps": [], "error": "Er loopt al een wijziging. Probeer het zo opnieuw."}
            run = Run()
            try:
                action(run, body)
                log.info("Actie gelukt: %s %s", action.__name__, body.get("host") or body.get("name") or "")
                return {"ok": True, "steps": run.steps}
            except Exception as e:
                if isinstance(e, (Stop, ApiError)):
                    error = str(e)
                else:
                    log.exception("Actie %s mislukt", action.__name__)
                    error = "Onverwachte fout. Controleer het overzicht en de logboeken."
                run.rollback()  # alleen toevoegen en aanzetten hebben iets terug te draaien
                return {"ok": False, "steps": run.steps, "error": error,
                        "needs_open": getattr(e, "needs_open", False)}
            finally:
                self.lock.release()
        return call

    def _name(self, world, value):
        name = str(value or "").strip().lower()
        if name == world.domain or "*" in name or not in_domain(name, world.domain):
            raise Stop("Deze naam kan Gate niet wijzigen.")
        return name

    def add(self, run, body):
        world = World(self.config.get())
        label = str(body.get("name") or "").strip().lower()
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", label):
            raise Stop("Kies een naam met alleen letters, cijfers en streepjes, zonder punt.")
        name = f"{label}.{world.domain}"

        usable = [t for t in world.tunnels if t["ingress"] is not None]
        score = {t["id"]: sum(in_domain((r.get("hostname") or "").lower(), world.domain) for r in t["ingress"])
                 for t in usable}
        best = [t for t in usable if score[t["id"]] == max(score.values())]
        if len(best) != 1:
            raise Stop("Gate weet niet welke tunnel bedoeld is. Voeg de eerste route in Cloudflare toe.")
        tunnel = best[0]
        if world.routed(name):
            raise Stop(f"{name} staat al in de tunnel.")
        if self.paused.get(name):
            raise Stop(f"{name} is uitgezet. Gebruik de knop Aanzetten.")

        existing, host = world.proxies(name), None
        if existing:
            if not existing[0].get("enabled"):
                raise Stop("De proxy host in NPM staat uit. Zet hem daar eerst aan.")
        else:
            port = str(body.get("port") or "").strip()
            if not port.isdecimal() or not 0 < int(port) < 65536:
                raise Stop("Vul de poort van de app in, bijvoorbeeld 8080.")
            address = str(body.get("host") or "").strip() or world.npm_ip
            if not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", address):
                raise Stop("Vul bij het IP-adres alleen een adres of hostnaam in.")
            fitting = [c for c in certificates(world.certs, [], world.domain)
                       if c["days"] >= 0 and any(d.lower() == name or d.lower() == f"*.{world.domain}"
                                                 for d in c["domains"])]
            if not fitting:
                raise Stop(f"NPM heeft geen geldig certificaat voor {name}.")
            wanted = max(fitting, key=lambda c: c["days"])
            host = {"domain_names": [name], "forward_scheme": "https" if body.get("scheme") == "https" else "http",
                    "forward_host": address, "forward_port": int(port), "certificate_id": wanted["id"],
                    "ssl_forced": True, "http2_support": True, "allow_websocket_upgrade": body.get("websockets") is True}
        world.dns_plan(name, tunnel["id"])
        world.require_lock(name, body.get("allow_open") is True)

        # Neem de instellingen over van een bestaande route naar NPM.
        like = [r for r in tunnel["ingress"] if urlsplit(r.get("service", "")).hostname == world.npm_ip
                and urlsplit(r["service"]).scheme in ("http", "https") and not r.get("path")]
        like.sort(key=lambda r: urlsplit(r["service"]).scheme != "https")
        service = like[0]["service"] if like else f"https://{world.npm_ip}:443"
        options = {k: v for k, v in ((like[0].get("originRequest") if like else None) or {}).items()
                   if k not in ("access", "originServerName", "httpHostHeader")}
        if service.startswith("https:") and not options.get("noTLSVerify"):
            options["matchSNItoHost"] = True

        if host:
            run.do("Proxy host in NPM aangemaakt", lambda: world.npm.create_host(host), world.npm.delete_host)
        else:
            run.note("Proxy host in NPM bestond al", "ok")
        world.add_dns(run, name, tunnel["id"])
        world.add_route(run, name, tunnel["id"], [{"hostname": name, "service": service, "originRequest": options}])

    def disable(self, run, body):
        world = World(self.config.get())
        name = self._name(world, body.get("host"))
        found = world.routed(name)
        if len(found) != 1:
            raise Stop("Gate vindt niet precies één tunnel met deze route.")
        tunnel = found[0]["id"]
        self.paused.set(name, {"tunnel": tunnel, "rules": named(found[0]["ingress"], name)})
        run.do("Tunnelroute weggehaald", lambda: world.change_routes(
            tunnel, lambda i: [r for r in i if (r.get("hostname") or "").lower() != name]))
        if any(best_match(name, {(r.get("hostname") or "").lower()}) for r in found[0]["ingress"]
               if "*" in (r.get("hostname") or "")):
            run.note("Let op: een wildcardroute houdt deze naam nog bereikbaar.")

    def enable(self, run, body):
        world = World(self.config.get())
        name = self._name(world, body.get("host"))
        saved = self.paused.get(name)
        if not saved:
            raise Stop("Gate heeft voor deze naam geen uitgezette route.")
        if world.routed(name):
            self.paused.set(name, None)
            raise Stop("Deze route staat al in de tunnel.")
        if saved["tunnel"] not in [t["id"] for t in world.tunnels]:
            raise Stop("De tunnel van deze dienst bestaat niet meer.")
        world.dns_plan(name, saved["tunnel"])
        world.require_lock(name, body.get("allow_open") is True)
        world.add_dns(run, name, saved["tunnel"])
        world.add_route(run, name, saved["tunnel"], saved["rules"])
        self.paused.set(name, None)

    def delete(self, run, body):
        world = World(self.config.get())
        name = self._name(world, body.get("host"))
        if str(body.get("confirm") or "").strip().lower() != name:
            raise Stop("De getypte naam klopt niet. Er is niets verwijderd.")
        for tunnel in world.routed(name):
            run.do("Tunnelroute verwijderd", lambda: world.change_routes(
                tunnel["id"], lambda i: [r for r in i if (r.get("hostname") or "").lower() != name]))
        hidden = {f"{t['id']}.cfargotunnel.com" for t in world.tunnels if t["ingress"] is None}
        for record in world.records(name):
            if record.get("content", "").lower() in hidden:
                run.note("DNS-record gelaten: het hoort bij een tunnel die Gate niet kan lezen.")
            elif record.get("type") == "CNAME" and record.get("content", "").lower().endswith(".cfargotunnel.com"):
                run.do("DNS-record verwijderd", lambda: world.cf.delete_dns(world.zone, record["id"]))
            else:
                run.note(f"{record.get('type')}-record gelaten: het wijst niet naar een tunnel.")
        for host in world.proxies(name) if body.get("delete_npm") is True else []:
            if len(host["domain_names"]) > 1:
                run.note("Proxy host in NPM gelaten: hij hoort ook bij andere namen.")
            else:
                run.do("Proxy host in NPM verwijderd", lambda: world.npm.delete_host(host["id"]))
        self.paused.set(name, None)
        if not run.steps:
            run.note("Er was niets te verwijderen.")

    def revoke(self, run, body):
        cfg = self.config.get()
        if cfg["demo"]:
            raise Stop("In de demostand wordt niets gewijzigd.")
        if not cfg["domain"] or not cfg["cf_token"]:
            raise Stop("Vul eerst domein en Cloudflare-token in.")
        email = str(body.get("email") or "").strip()
        if not re.fullmatch(r"[^@\s]{1,100}@[^@\s]{1,150}", email):
            raise Stop("Vul een geldig e-mailadres in.")
        cf = Cloudflare(cfg["cf_token"])
        _, account = cf.zone(cfg["domain"])
        run.do(f"{email} overal uitgelogd", lambda: cf.revoke(account, email))
