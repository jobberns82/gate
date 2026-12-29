"""Haalt alles op. Lukt één onderdeel niet, dan blijft de rest zichtbaar."""
import logging, threading, time
from concurrent.futures import ThreadPoolExecutor

from . import docker, overview
from .clients import ApiError, Cloudflare

log = logging.getLogger("gate")
CACHE_SECONDS, FRESH_SECONDS = 60, 5


class Collector:
    def __init__(self, config, paused, stops, engine, source=None):
        # source: voor tests, levert de gegevens zonder Cloudflare
        self.config, self.paused, self.stops, self.engine, self.source = config, paused, stops, engine, source
        self.lock, self.busy = threading.Lock(), threading.Lock()
        self.reach = None  # de bereikbaarheidscheck; de app vult hem in
        self.cache, self.generation = None, 0

    def clear(self):
        """Na een wijziging: oude gegevens nooit meer tonen, ook niet van een ronde die nog loopt."""
        with self.lock:
            self.cache, self.generation = None, self.generation + 1

    def get(self, refresh=False):
        """Verouderde gegevens komen meteen terug (updating) terwijl op de achtergrond nieuwe worden gehaald."""
        with self.lock:
            cache = self.cache
        if cache is None or refresh:
            return self.update(FRESH_SECONDS if refresh else CACHE_SECONDS)
        if time.time() - cache["time"] < CACHE_SECONDS:
            return cache
        if not self.busy.locked():
            threading.Thread(target=self.update, daemon=True).start()
        return {**cache, "updating": True}

    def update(self, limit=CACHE_SECONDS):
        with self.busy:
            with self.lock:
                cache, generation = self.cache, self.generation
            if cache is not None and time.time() - cache["time"] < limit:
                return cache
            result = self.collect()
            with self.lock:
                if generation == self.generation:
                    self.cache = result
            return result

    def collect(self):
        cfg, errors = self.config.get(), []

        def attempt(read):
            try:
                return read()
            except ApiError as e:
                message = str(e)
            except Exception:
                log.exception("Onverwachte fout bij uitlezen")
                message = "Onverwachte fout bij het uitlezen. Kijk in de logboeken van de container."
            if message not in errors:
                errors.append(message)
            return None

        missing = []
        if self.source:
            data = self.source()
        else:
            data = dict.fromkeys(("tunnels", "dns", "apps", "hosts", "certs", "logins", "policies"))
            data["domain"] = cfg["domain"]
            data["proxy_address"] = cfg["server_ip"] or None
            if not cfg["domain"]:
                missing.append("domein")
            if not cfg["cf_token"]:
                missing.append("Cloudflare-token")
            if not cfg["server_ip"]:
                missing.append("IP-adres van de server")
            # Alles tegelijk ophalen: de langzaamste bepaalt de wachttijd, niet de optelsom.
            with ThreadPoolExecutor(max_workers=8) as pool:
                local = pool.submit(attempt, self.engine.read)
                raw = pool.submit(docker.read)
                if cfg["domain"] and cfg["cf_token"]:
                    cf = Cloudflare(cfg["cf_token"])
                    ids = attempt(lambda: cf.zone(cfg["domain"]))
                    if ids:
                        zone, account = ids
                        reads = {"tunnels": lambda: cf.tunnels(account), "dns": lambda: cf.dns_records(zone),
                                 "apps": lambda: cf.access_apps(account), "logins": lambda: cf.logins(account),
                                 "policies": lambda: cf.access_policies(account)}
                        waiting = {key: pool.submit(attempt, read) for key, read in reads.items()}
                        data.update({key: job.result() for key, job in waiting.items()})
                if not self.engine.healthy():
                    errors.append("Nginx draait niet. Controleer of de poorten 80 en 443 vrij zijn en herstart de container.")
                if local.result():
                    data["hosts"], data["certs"] = local.result()
                data["containers"] = None if raw.result() is None else docker.containers(raw.result(), cfg["server_ip"] or None)

        def process():
            tunnels, services = overview.build(data["domain"], data["tunnels"], data["dns"], data["apps"],
                                               data["hosts"], data["proxy_address"],
                                               self.paused.names() | self.stops.names()) \
                if data["domain"] else ([], [])
            certs = overview.certificates(data["certs"], data["hosts"], data["domain"])
            reach = self.reach
            for service in services:
                since = reach.down(service["host"]) if reach else None
                if since:
                    moment, why = time.strftime("%H:%M", time.localtime(since)), reach.reason(service["host"])
                    service["problems"].append({"level": "bad", "text": f"De app reageert niet (sinds {moment}){': ' + why if why else ''}."})
                    service["down"] = True
            return {"tunnels": tunnels, "services": services, "certificates": certs,
                    "logins": None if data["logins"] is None else overview.logins(data["logins"]),
                    "attention": overview.attention(tunnels, services, certs)}

        result = attempt(process) or {"tunnels": [], "services": [], "certificates": [], "logins": None,
                                      "attention": []}
        complete = not missing and not errors
        result["policies"] = overview.policy_choices(data["policies"])
        result["containers"] = docker.coverage(data.get("containers"), data["hosts"]) \
            if data.get("containers") is not None else None
        for container in result["containers"] or []:
            container["ignored"] = container["name"] in cfg["ignored"]
            if container["ports"] and not container["covered"] and not container["ignored"] and cfg["server_ip"]:
                result["attention"].append({"level": "warn", "title": container["name"], "container": container["name"],
                                            "text": "Draait zonder toegang. Er is geen reverse proxy ingesteld."})
        result["stopped"] = len(self.stops.names())
        return {**result, "domain": data["domain"], "proxy_address": data["proxy_address"], "missing": missing, "errors": sorted(set(errors)), "complete": complete,
                "known": {k: data[k] is not None for k in ("tunnels", "dns", "apps", "hosts", "certs", "logins")},
                "time": time.time()}
