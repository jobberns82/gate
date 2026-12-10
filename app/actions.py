"""Wijzigingen in de reverse proxy, DNS en de tunnel. Elke actie leest eerst alles vers uit.

Volgorde: bij openzetten komt de tunnelroute als laatste, bij sluiten als eerste.
"""
import copy, ipaddress, json, logging, os, re, threading
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import check, importer, ports
from .auth import write_private
from .clients import ApiError, Cloudflare
from .overview import best_match, certificates, in_domain, login_info, protection, usable_policy

log = logging.getLogger("gate")
TITLES = {"add": "Dienst toegevoegd", "edit": "Dienst bewerkt", "enable": "Externe toegang hervat",
          "disable": "Externe toegang gestopt", "delete": "Dienst verwijderd", "revoke": "Sessies ingetrokken",
          "login": "Toegang opgeslagen", "unlock": "Toegangscontrole verwijderd",
          "stop": "Noodstop geactiveerd", "resume": "Alle externe toegang hervat", "check": None,
          "import_hosts": "Hosts uit NPM geïmporteerd"}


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


def points_to_gate(service, address):
    """True als deze tunnelroute naar Gate wijst: dit adres en de poort waarop Gate van buiten bereikbaar is."""
    parts = urlsplit(service)
    wanted = {"http": ports.HTTP, "https": ports.HTTPS}.get(parts.scheme)
    try:
        port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    except ValueError:
        return False
    return wanted is not None and parts.hostname == address and port == wanted


def insert_rules(ingress, name, rules):
    """Vóór de vangnetregel en vóór een wildcard die deze naam ook zou pakken."""
    for index, rule in enumerate(ingress):
        host = (rule.get("hostname") or "").lower()
        if not host or ("*" in host and best_match(name, {host})):
            return ingress[:index] + rules + ingress[index:]
    raise Stop("De tunnel heeft geen vangnetregel. Controleer de tunnel in Cloudflare.")


def named(ingress, name):
    return [r for r in ingress if (r.get("hostname") or "").lower() == name]


DURATIONS = ("24h", "168h", "730h")
APP_FIXED = ("id", "uid", "aud", "created_at", "updated_at")
POLICY_FIXED = ("id", "uid", "account_id", "created_at", "updated_at", "app_count", "reusable")


def emails(value):
    found = list(dict.fromkeys(p.lower() for p in re.split(r"[\s,;]+", str(value or "")) if p))
    if not found:
        raise Stop("Vul minstens één e-mailadres in.")
    if len(found) > 50:
        raise Stop("Vul hooguit 50 e-mailadressen in.")
    for address in found:
        if not re.fullmatch(r"[^@\s*]{1,100}@[a-z0-9-]+(\.[a-z0-9-]+)+", address):
            raise Stop(f"“{address[:60]}” is geen geldig e-mailadres.")
    return found


def duration(value):
    if value not in DURATIONS:
        raise Stop("Kies een sessieduur.")
    return value


def rules(addresses):
    return [{"email": {"email": a}} for a in addresses]


def chosen_policy(cf, account, number):
    found = next((p for p in cf.access_policies(account) if p.get("id") == number), None)
    if not found or not usable_policy(found):
        raise Stop("Deze policy kan niet worden gebruikt. Ververs het overzicht.")
    return found


def create_login(run, cf, account, name, addresses, length, existing=None):
    """Nieuw inlogscherm voor precies deze naam: eerst de regel (of een bestaande), dan het scherm."""
    policy = existing["id"] if existing else run.do("Toegangsbeleid aangemaakt",
                    lambda: cf.access("POST", account, "policies",
                                      {"name": f"Gate: {name}", "decision": "allow", "include": rules(addresses)})["id"],
                    lambda number: cf.access("DELETE", account, f"policies/{number}"))
    run.do("Toegangscontrole aangemaakt",
           lambda: cf.access("POST", account, "apps", {
               "name": name, "type": "self_hosted", "domain": name,
               "destinations": [{"type": "public", "uri": name}], "session_duration": length,
               "policies": [{"id": policy, "precedence": 1}]})["id"],
           lambda number: cf.access("DELETE", account, f"apps/{number}"))


def change_login(run, cf, account, info, addresses, length):
    """Past de e-mailadressen en de duur aan en laat alle andere instellingen staan."""
    app = cf.access("GET", account, f"apps/{info['app_id']}")
    links = app.get("policies") or []
    if len(links) != 1:
        raise Stop("De toegang is net gewijzigd. Ververs het overzicht.")
    link = links[0]
    path = f"policies/{link['id']}" if link.get("reusable") else f"apps/{info['app_id']}/policies/{link['id']}"
    old = cf.access("GET", account, path)
    old_policy = {k: v for k, v in old.items() if k not in POLICY_FIXED}
    new_policy = {**old_policy, "include": rules(addresses)}
    new_length = length if length != info["duration"] else None
    if new_length:
        if not link.get("reusable"):
            raise Stop("Gate kan bij deze oudere toegangscontrole de duur niet wijzigen. Kies “Niet wijzigen”.")
        if old_policy.get("session_duration") and not info["shared"]:
            new_policy["session_duration"] = new_length
    if new_policy != old_policy:
        run.do("Toegestane gebruikers aangepast" if new_policy["include"] != old_policy.get("include")
               else "Sessieduur van de policy aangepast",
               lambda: cf.access("PUT", account, path, new_policy),
               lambda _: cf.access("PUT", account, path, old_policy))
    if new_length:
        old_app = {k: v for k, v in app.items() if k not in APP_FIXED}
        old_app["policies"] = [{"id": link["id"], "precedence": link.get("precedence") or 1}]
        run.do("Sessieduur aangepast",
               lambda: cf.access("PUT", account, f"apps/{info['app_id']}",
                                 {**old_app, "session_duration": new_length}),
               lambda _: cf.access("PUT", account, f"apps/{info['app_id']}", old_app))
        if old_policy.get("session_duration") and info["shared"]:
            run.note("Let op: de gedeelde policy heeft een eigen sessieduur, die voorrang heeft.")
    if not run.steps:
        run.note("Er was niets te wijzigen.", "ok")


class World:
    """Een verse momentopname van Cloudflare en de reverse proxy."""
    def __init__(self, cfg, engine, use_proxy=True):
        if cfg["demo"]:
            raise Stop("In de demostand wordt niets gewijzigd.")
        needed = ("domain", "cf_token", "server_ip") if use_proxy else ("domain", "cf_token")
        if not all(cfg[k] for k in needed):
            raise Stop("Vul eerst alle koppelingen in bij Instellingen.")
        self.domain = cfg["domain"]
        self.cf = Cloudflare(cfg["cf_token"])
        self.zone, self.account = self.cf.zone(self.domain)
        self.tunnels = self.cf.tunnels(self.account)
        self.dns = self.cf.dns_records(self.zone)
        self.config = cfg
        if use_proxy:  # de noodknop moet ook werken als de reverse proxy plat ligt
            self.proxy_ip = cfg["server_ip"]
            self.engine = engine
            self.hosts, certs = engine.read()
            # Testcertificaten tellen alleen mee zolang Gate op testcertificaten staat.
            self.certs = [c for c in certs if cfg["acme_staging"] or not c.get("test")]

    def records(self, name):
        return [r for r in self.dns if r["name"].lower() == name]

    def proxies(self, name):
        return [h for h in self.hosts if name in [d.lower() for d in h.get("domain_names") or []]]

    def routed(self, name):
        return [t for t in self.tunnels if named(t["ingress"] or [], name)]

    def public_path(self, name):
        """Waarom deze naam ook zonder eigen tunnelroute van buiten bereikbaar kan zijn, of None."""
        for tunnel in self.tunnels:
            if any("*" in (r.get("hostname") or "") and best_match(name, {r["hostname"].lower()})
                   for r in tunnel["ingress"] or []):
                return "Een wildcardroute in de tunnel pakt ook"
        found = {r["name"].lower() for r in self.dns if r.get("type") in ("A", "AAAA", "CNAME")}
        match = best_match(name, found)
        hidden = {f"{t['id']}.cfargotunnel.com" for t in self.tunnels if t["ingress"] is None}
        for record in self.records(match) if match else []:
            content = record.get("content", "").lower()
            if record.get("type") == "CNAME":
                if content in hidden or not content.endswith(".cfargotunnel.com"):
                    return "Een DNS-record in Cloudflare wijst mogelijk naar buiten voor"
            elif record.get("type") in ("A", "AAAA"):
                try:
                    public = ipaddress.ip_address(content).is_global
                except ValueError:
                    public = True
                if public:
                    return "Een DNS-record in Cloudflare wijst naar een openbaar adres voor"
        return None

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
            why = {"none": "Er staat geen Cloudflare-toegangscontrole voor", "open": "De toegangscontrole laat iedereen door bij",
                   "partly": "De toegangscontrole heeft een uitzondering bij",
                   "unknown": "Gate kan de toegang niet beoordelen van"}[level]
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
    def __init__(self, config, paused, stops, journal, engine):
        self.config, self.paused, self.stops, self.journal, self.engine = config, paused, stops, journal, engine
        self.lock = threading.Lock()
        self.table = {name: self._wrap(getattr(self, name)) for name in tuple(TITLES)}

    def _wrap(self, action):
        def call(body):
            if not self.lock.acquire(blocking=False):
                return {"ok": False, "steps": [], "error": "Er loopt al een wijziging. Probeer het zo opnieuw."}
            run = Run()
            title = TITLES[action.__name__]
            subject = body.get("host") or body.get("email")
            if action.__name__ == "add":
                subject = f"{str(body.get('name') or '').strip().lower()}.{self.config.get()['domain']}"
            try:
                action(run, body)
                log.info("Actie gelukt: %s %s", action.__name__, subject or "")
                if title:
                    self.journal.add(title, subject or "", True, run.steps)
                return {"ok": True, "steps": run.steps}
            except Exception as e:
                if isinstance(e, (Stop, ApiError)):
                    error = str(e)
                else:
                    log.exception("Actie %s mislukt", action.__name__)
                    error = "Onverwachte fout. Controleer het overzicht en de logboeken."
                run.rollback()  # verwijderen en uitzetten hebben niets terug te draaien
                needs_open = getattr(e, "needs_open", False)
                if title and not needs_open:
                    self.journal.add(title, subject or "", False, run.steps, error)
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
        world = World(self.config.get(), self.engine)
        label = str(body.get("name") or "").strip().lower()
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", label):
            raise Stop("Kies een naam met alleen letters, cijfers en streepjes, zonder punt.")
        name = f"{label}.{world.domain}"
        if world.routed(name):
            raise Stop(f"{name} staat al in de tunnel.")
        if self.paused.get(name) or self.stops.get(name):
            raise Stop(f"Externe toegang tot {name} is gestopt. Gebruik de knop Externe toegang hervatten.")
        if body.get("outside") is True:
            self._add_outside(run, body, world, name)
        else:
            self._add_home(run, body, world, name)

    def _new_host(self, body, world, name):
        port = str(body.get("port") or "").strip()
        if not port.isdecimal() or not 0 < int(port) < 65536:
            raise Stop("Vul de poort van de app in, bijvoorbeeld 8080.")
        address = str(body.get("host") or "").strip() or world.proxy_ip
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", address):
            raise Stop("Vul bij het IP-adres alleen een adres of hostnaam in.")
        chosen = str(body.get("certificate") or "")
        secure = chosen != "none"
        if not secure and body.get("outside") is True:
            raise Stop("Externe publicatie vereist een certificaat.")
        fitting = [c for c in certificates(world.certs, [], world.domain)
                   if c["days"] >= 0 and any(d.lower() == name or d.lower() == f"*.{world.domain}"
                                             for d in c["domains"])]
        if chosen not in ("", "none"):
            fitting = [c for c in fitting if str(c["id"]) == chosen]
            if not fitting:
                raise Stop(f"Het gekozen certificaat is niet geldig voor {name}.")
        if secure and not fitting and chosen:
            raise Stop(f"Het gekozen certificaat is niet geldig voor {name}.")
        # Zonder passend certificaat vraagt Gate er later een aan (None), vlak voordat de host wordt gemaakt.
        number = (max(fitting, key=lambda c: c["days"])["id"] if fitting else None) if secure else 0
        return {"domain_names": [name], "forward_scheme": "https" if body.get("scheme") == "https" else "http",
                "forward_host": address, "forward_port": int(port), "certificate_id": number,
                "ssl_forced": secure, "http2_support": secure,
                "allow_websocket_upgrade": body.get("websockets") is True}

    def _certify(self, run, world, host, name):
        """Vraagt zo nodig een certificaat aan. Pas als alle controles geslaagd zijn."""
        if host["certificate_id"] is None:
            host["certificate_id"] = run.do("Certificaat aangevraagd bij Let's Encrypt",
                                            lambda: world.engine.issue(name, world.config))

    def _add_home(self, run, body, world, name):
        """Alleen een proxy host in Gate. In Cloudflare verandert niets."""
        if world.proxies(name):
            raise Stop(f"{name} bestaat al in Gate.")
        host = self._new_host(body, world, name)
        why = world.public_path(name)
        if why:
            if body.get("allow_open") is not True:
                if why.startswith("Een wildcardroute"):  # daar kan toegangscontrole voor staan
                    world.require_lock(name, False)
                else:
                    raise Stop(f"{why} {name}. Er is niets gewijzigd.", needs_open=True)
            run.note(f"Let op: {why.lower()} deze naam, dus de dienst is mogelijk ook extern bereikbaar.")
        self._certify(run, world, host, name)
        run.do("Proxy host aangemaakt", lambda: world.engine.create_host(host), world.engine.delete_host)
        run.note(f"Werkt de naam intern nog niet? Laat {name} in je thuis-DNS (zoals AdGuard Home) "
                 f"naar {world.proxy_ip} wijzen.", "ok")

    def _add_outside(self, run, body, world, name):
        usable = [t for t in world.tunnels if t["ingress"] is not None]
        score = {t["id"]: sum(in_domain((r.get("hostname") or "").lower(), world.domain) for r in t["ingress"])
                 for t in usable}
        best = [t for t in usable if score[t["id"]] == max(score.values())]
        if len(best) != 1:
            raise Stop("Gate weet niet welke tunnel bedoeld is. Voeg de eerste route in Cloudflare toe.")
        tunnel = best[0]
        existing = world.proxies(name)
        if existing and not existing[0].get("enabled"):
            raise Stop("De proxy host staat uit. Schakel die eerst in.")
        host = None if existing else self._new_host(body, world, name)
        world.dns_plan(name, tunnel["id"])
        login = None
        existing_policy = str(body.get("policy") or "")
        if existing_policy or str(body.get("emails") or "").strip():
            policy = chosen_policy(world.cf, world.account, existing_policy) if existing_policy else None
            addresses = [] if policy else emails(body.get("emails"))
            login = addresses, duration(body.get("duration")), policy
            apps = world.cf.access_apps(world.account)
            if login_info(name, apps).get("own"):
                raise Stop(f"{name} heeft al eigen toegangscontrole. Laat de e-mailadressen leeg.")
            planned = {"domain": name, "policies": [login[2] or {"decision": "allow", "include": rules(login[0])}]}
            if protection(name, apps + [planned]) != "locked" and body.get("allow_open") is not True:
                raise Stop(f"Voor {name} bestaat een uitzondering op de toegangscontrole. Er is niets gewijzigd.",
                           needs_open=True)
        else:
            world.require_lock(name, body.get("allow_open") is True)

        # Neem de instellingen over van een bestaande route naar Gate.
        like = [r for r in tunnel["ingress"] if points_to_gate(r.get("service", ""), world.proxy_ip)
                and not r.get("path")]
        like.sort(key=lambda r: urlsplit(r["service"]).scheme != "https")
        service = like[0]["service"] if like else f"https://{world.proxy_ip}:{ports.HTTPS}"
        options = {k: v for k, v in ((like[0].get("originRequest") if like else None) or {}).items()
                   if k not in ("access", "originServerName", "httpHostHeader")}
        if service.startswith("https:") and not options.get("noTLSVerify"):
            options["matchSNItoHost"] = True

        if login:  # eerst het slot, daarna pas openzetten
            create_login(run, world.cf, world.account, name, *login)
        if host:
            self._certify(run, world, host, name)
            run.do("Proxy host aangemaakt", lambda: world.engine.create_host(host), world.engine.delete_host)
        else:
            run.note("Proxy host bestond al", "ok")
        world.add_dns(run, name, tunnel["id"])
        world.add_route(run, name, tunnel["id"], [{"hostname": name, "service": service, "originRequest": options}])

    def disable(self, run, body):
        world = World(self.config.get(), self.engine)
        name = self._name(world, body.get("host"))
        found = world.routed(name)
        if len(found) != 1:
            raise Stop("Gate vindt niet precies één tunnel met deze route.")
        tunnel = found[0]["id"]
        self.paused.set(name, {"tunnel": tunnel, "rules": named(found[0]["ingress"], name)})
        run.do("Tunnelroute verwijderd", lambda: world.change_routes(
            tunnel, lambda i: [r for r in i if (r.get("hostname") or "").lower() != name]))
        self.stops.set(name, None)
        if any(best_match(name, {(r.get("hostname") or "").lower()}) for r in found[0]["ingress"]
               if "*" in (r.get("hostname") or "")):
            run.note("Let op: een wildcardroute houdt deze naam nog bereikbaar.")

    def enable(self, run, body):
        world = World(self.config.get(), self.engine)
        name = self._name(world, body.get("host"))
        saved = self.paused.get(name)
        if not saved:
            parts = (self.stops.get(name) or {}).get("parts") or []
            if len(parts) > 1:
                raise Stop("Deze naam stond in meer tunnels. Gebruik Alle externe toegang hervatten.")
            saved = parts[0] if parts else None
        if not saved:
            raise Stop("Gate heeft voor deze naam geen gestopte route.")
        if world.routed(name):
            self.paused.set(name, None)
            self.stops.set(name, None)
            raise Stop("Deze route staat al in de tunnel.")
        if saved["tunnel"] not in [t["id"] for t in world.tunnels]:
            raise Stop("De tunnel van deze dienst bestaat niet meer.")
        world.dns_plan(name, saved["tunnel"])
        world.require_lock(name, body.get("allow_open") is True)
        world.add_dns(run, name, saved["tunnel"])
        world.add_route(run, name, saved["tunnel"], saved["rules"])
        self.paused.set(name, None)
        self.stops.set(name, None)

    def stop(self, run, body):
        """Noodknop: haalt alle routes van dit domein uit de tunnels en bewaart ze."""
        if str(body.get("confirm") or "").strip().lower() != "stop":
            raise Stop("Typ stop ter bevestiging. Er is niets gewijzigd.")
        world, failed = World(self.config.get(), self.engine, use_proxy=False), False
        for tunnel in world.tunnels:
            if tunnel["ingress"] is None:
                run.note(f"Tunnel {tunnel.get('name')} kan Gate niet wijzigen. Schakel die handmatig uit.", "failed")
                failed = True
                continue
            found = {}
            for order, rule in enumerate(tunnel["ingress"]):
                name = (rule.get("hostname") or "").lower()
                if name and in_domain(name, world.domain):
                    found.setdefault(name, {"tunnel": tunnel["id"], "order": order, "rules": []})["rules"].append(rule)
            if not found:
                continue
            try:
                for name, part in found.items():  # eerst bewaren, dan pas weghalen
                    others = [x for x in (self.stops.get(name) or {}).get("parts", []) if x["tunnel"] != tunnel["id"]]
                    self.stops.set(name, {"parts": others + [part]})
                run.do(f"{len(found)} namen: externe toegang gestopt in tunnel {tunnel.get('name')}",
                       lambda: world.change_routes(tunnel["id"], lambda i: [
                           r for r in i if (r.get("hostname") or "").lower() not in found]))
            except (Stop, ApiError) as e:
                run.note(str(e), "failed")
                failed = True
        for tunnel in world.tunnels:
            last = (tunnel["ingress"] or [{}])[-1]
            if last and not str(last.get("service", "")).startswith("http_status:"):
                run.note(f"Tunnel {tunnel.get('name')} stuurt al het overige nog door. Controleer die regel in Cloudflare.",
                         "warn")
        if failed:
            raise Stop("Niet alle externe toegang kon worden gestopt. Controleer Cloudflare.")
        if not run.steps:
            run.note("Er waren geen externe tunnelroutes.", "ok")

    def resume(self, run, body):
        world = World(self.config.get(), self.engine, use_proxy=False)
        names = sorted(self.stops.names())
        if not names:
            raise Stop("De noodstop heeft niets gestopt.")
        apps = world.cf.access_apps(world.account)
        unlocked = [n for n in names if protection(n, apps) != "locked"]
        if unlocked and body.get("allow_open") is not True:
            raise Stop(f"Zonder volledige toegangscontrole: {', '.join(unlocked)}. Er is niets gewijzigd.", needs_open=True)
        parts = [part for n in names for part in self.stops.get(n)["parts"]]
        known = {t["id"] for t in world.tunnels}
        for tunnel in sorted({p["tunnel"] for p in parts}):
            if tunnel not in known:
                run.note("Een tunnel van toen bestaat niet meer. Die routes zijn overgeslagen.", "warn")
                continue
            saved = [r for p in sorted((p for p in parts if p["tunnel"] == tunnel), key=lambda p: p["order"])
                     for r in p["rules"]]
            added = []

            def put(ingress):
                added.clear()
                present = {((r.get("hostname") or "").lower(), r.get("path")) for r in ingress}
                for rule in saved:
                    key = (rule["hostname"].lower(), rule.get("path"))
                    if key not in present:
                        ingress = insert_rules(ingress, key[0], [rule])
                        added.append(rule)
                return ingress

            run.do("Tunnelroutes teruggezet", lambda: world.change_routes(tunnel, put),
                   lambda _, t=tunnel, a=added: world.change_routes(t, lambda i: [r for r in i if r not in a]))
        for name in names:
            self.stops.set(name, None)

    def edit(self, run, body):
        """Past alleen de gewijzigde velden van een proxy host aan."""
        world = World(self.config.get(), self.engine)
        name = self._name(world, body.get("host"))
        found = world.proxies(name)
        if len(found) != 1:
            raise Stop("Gate vindt niet precies één proxy host voor deze naam.")
        host = found[0]
        others = [d for d in host.get("domain_names") or [] if d.lower() != name]
        if others and body.get("shared_ok") is not True:
            raise Stop(f"Dit geldt ook voor {', '.join(others)}. Vink aan dat dit de bedoeling is.")
        port = str(body.get("port") or "").strip()
        if not port.isdecimal() or not 0 < int(port) < 65536:
            raise Stop("Vul de poort van de app in, bijvoorbeeld 8080.")
        address = str(body.get("address") or "").strip()
        if address != host.get("forward_host") and not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", address):
            raise Stop("Vul bij het IP-adres alleen een adres of hostnaam in.")
        if body.get("scheme") not in ("http", "https"):
            raise Stop("Kies http of https.")
        wanted = {"forward_host": address, "forward_port": int(port), "forward_scheme": body["scheme"],
                  "allow_websocket_upgrade": body.get("websockets") is True}
        choice = str(body.get("certificate") or "")
        if choice == "none":
            if world.routed(name) or others:
                raise Stop("Zonder certificaat is alleen mogelijk bij een interne dienst.")
            wanted.update(certificate_id=0, ssl_forced=False, http2_support=False)
        elif choice:
            fits = [c for c in certificates(world.certs, [], world.domain) if str(c["id"]) == choice
                    and c["days"] >= 0 and all(any(d.lower() in (n, "*." + n.partition(".")[2])
                                                   for d in c["domains"])
                                               for n in [name, *(o.lower() for o in others)])]
            if not fits:
                raise Stop(f"Het gekozen certificaat is niet geldig voor {name}.")
            if fits[0]["id"] != host.get("certificate_id"):
                wanted.update(certificate_id=fits[0]["id"], ssl_forced=True, http2_support=True)
        changed = {k: v for k, v in wanted.items() if v != host.get(k) and not (v is False and not host.get(k))}
        if not changed:
            return run.note("Er was niets te wijzigen.", "ok")
        old = {k: host.get(k) if k in ("forward_host", "forward_port", "forward_scheme")
               else (host.get(k) or 0) if k == "certificate_id" else bool(host.get(k)) for k in changed}
        run.do("Proxy host aangepast", lambda: world.engine.update_host(host["id"], changed),
               lambda _: world.engine.update_host(host["id"], old))

    def import_hosts(self, run, body):
        """Neemt de proxy hosts uit NPM over. Wat al bestaat of buiten je domein valt, slaat Gate over."""
        world = World(self.config.get(), self.engine)
        try:
            found = importer.read()
        except ValueError as e:
            raise Stop(str(e)) from None
        taken = {n for h in world.hosts for n in h["domain_names"]}
        imported = 0
        for old in found:
            for name in old["domain_names"]:
                if name in taken:
                    run.note(f"{name} bestaat al in Gate.")
                elif not in_domain(name, world.domain) or "*" in name:
                    run.note(f"{name} valt buiten {world.domain}.")
                else:
                    imported += self._import_one(run, world, name, old)
                    taken.add(name)
        if not found:
            raise Stop("De NPM-database bevat geen proxy hosts.")
        if not imported:
            raise Stop("Er is niets geïmporteerd.")

    def _import_one(self, run, world, name, old):
        secure = old["had_certificate"] or old["ssl_forced"]
        fitting = [c for c in certificates(world.certs, [], world.domain) if c["days"] >= 0
                   and any(d.lower() in (name, f"*.{world.domain}") for d in c["domains"])]
        host = {"domain_names": [name], "forward_scheme": old["forward_scheme"], "forward_host": old["forward_host"],
                "forward_port": old["forward_port"], "ssl_forced": old["ssl_forced"] and secure,
                "http2_support": old["http2_support"] and secure, "enabled": old["enabled"],
                "allow_websocket_upgrade": old["allow_websocket_upgrade"],
                "certificate_id": (max(fitting, key=lambda c: c["days"])["id"] if fitting else None) if secure else 0}
        try:
            self._certify(Run(), world, host, name)
            world.engine.create_host(host)
        except (ApiError, ValueError) as e:
            run.note(f"{name} niet geïmporteerd: {e}", "failed")
            return 0
        run.note(f"{name} geïmporteerd", "ok")
        return 1

    def check(self, run, body):
        cfg = self.config.get()
        if cfg["demo"]:
            raise Stop("In de demostand valt niets te controleren.")
        if not all(cfg[k] for k in ("domain", "cf_token", "server_ip")):
            raise Stop("Vul eerst alle koppelingen in bij Instellingen.")
        name = str(body.get("host") or "").strip().lower()
        if "*" in name or not in_domain(name, cfg["domain"]):
            raise Stop("Deze naam kan Gate niet controleren.")
        hosts = self.engine.read()[0]
        address = cfg["server_ip"]
        host = next((h for h in hosts if name in [d.lower() for d in h.get("domain_names") or []]), None)
        if host is None:
            run.note("Gate heeft geen proxy host met precies deze naam.", "warn")
        elif not host.get("enabled"):
            run.note("De proxy host staat uit.", "failed")
        else:
            check.check_app(run, host)
            check.check_proxy(run, host, address, name)
        check.check_cloudflare(run, Cloudflare(cfg["cf_token"]), cfg["domain"], name, hosts, address)

    def delete(self, run, body):
        world = World(self.config.get(), self.engine)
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
        for host in world.proxies(name) if body.get("delete_proxy") is True else []:
            if len(host["domain_names"]) > 1:
                run.note("Proxy host gelaten: hij hoort ook bij andere namen.")
            else:
                run.do("Proxy host verwijderd", lambda: world.engine.delete_host(host["id"]))
        self.paused.set(name, None)
        self.stops.set(name, None)
        if not run.steps:
            run.note("Er was niets te verwijderen.")

    def _access(self, body):
        """Verse gegevens voor een wijziging aan een inlogscherm."""
        cfg = self.config.get()
        if cfg["demo"]:
            raise Stop("In de demostand wordt niets gewijzigd.")
        if not cfg["domain"] or not cfg["cf_token"]:
            raise Stop("Vul eerst domein en Cloudflare-token in.")
        name = str(body.get("host") or "").strip().lower()
        if "*" in name or not in_domain(name, cfg["domain"]) \
                or not re.fullmatch(r"[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})+", name):
            raise Stop("Deze naam kan Gate niet wijzigen.")
        cf = Cloudflare(cfg["cf_token"])
        _, account = cf.zone(cfg["domain"])
        apps = cf.access_apps(account)
        info = login_info(name, apps)
        if (info.get("app_id") or "") != str(body.get("app_id") or ""):
            raise Stop("De toegang is intussen veranderd. Ververs het overzicht en probeer opnieuw.")
        return cf, account, name, apps, info

    def login(self, run, body):
        cf, account, name, _, info = self._access(body)
        if info["mode"] == "new" or (body.get("own") is True and not info["own"]):
            number = str(body.get("policy") or "")
            policy = chosen_policy(cf, account, number) if number else None
            addresses = [] if policy else emails(body.get("emails"))
            create_login(run, cf, account, name, addresses, duration(body.get("duration")), policy)
            return
        addresses = emails(body.get("emails"))
        if info["mode"] != "edit":
            raise Stop("Deze toegangscontrole heeft eigen instellingen. Pas die in Cloudflare aan.")
        if info["shared"] and body.get("shared_ok") is not True:
            raise Stop(f"Dit geldt ook voor {', '.join(info['shared'])}. Vink aan dat dit de bedoeling is.")
        length = body.get("duration") or info["duration"]
        if length != info["duration"]:
            duration(length)
        change_login(run, cf, account, info, addresses, length)

    def unlock(self, run, body):
        cf, account, name, apps, info = self._access(body)
        if str(body.get("confirm") or "").strip().lower() != name:
            raise Stop("De getypte naam klopt niet. Er is niets verwijderd.")
        if not info.get("removable"):
            raise Stop("Deze toegangscontrole geldt niet alleen voor deze naam. Pas die in Cloudflare aan.")
        app = next(a for a in apps if a.get("id") == info["app_id"])
        run.do("Toegangscontrole verwijderd", lambda: cf.access("DELETE", account, f"apps/{app['id']}"))
        for policy in app.get("policies") or []:
            used = any(p.get("id") == policy.get("id") for other in apps if other is not app
                       for p in other.get("policies") or [])
            if policy.get("reusable") and policy.get("name") == f"Gate: {name}" and not used:
                try:
                    run.do("Bijbehorende policy verwijderd",
                           lambda: cf.access("DELETE", account, f"policies/{policy['id']}"))
                except ApiError:
                    run.note("De policy is in Cloudflare behouden.")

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
        run.do(f"Sessies van {email} ingetrokken", lambda: cf.revoke(account, email))
