"""Haalt alles op. Lukt één onderdeel niet, dan blijft de rest zichtbaar."""
import logging, threading, time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from . import demo, overview
from .clients import ApiError, Cloudflare, Npm

log = logging.getLogger("gate")
CACHE_SECONDS, FRESH_SECONDS = 60, 5


class Collector:
    def __init__(self, config, paused, stops):
        self.config, self.paused, self.stops = config, paused, stops
        self.lock, self.busy = threading.Lock(), threading.Lock()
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
        if cfg["demo"]:
            data = demo.data()
        else:
            data = dict.fromkeys(("tunnels", "dns", "apps", "hosts", "certs", "logins", "policies"))
            data["domain"] = cfg["domain"]
            data["npm_address"] = urlsplit(cfg["npm_url"]).hostname if cfg["npm_url"] else None
            if not cfg["domain"]:
                missing.append("domein")
            if not cfg["cf_token"]:
                missing.append("Cloudflare-token")
            if not all(cfg[k] for k in ("npm_url", "npm_email", "npm_password")):
                missing.append("NPM-inlog")
            # Alles tegelijk ophalen: de langzaamste bepaalt de wachttijd, niet de optelsom.
            with ThreadPoolExecutor(max_workers=8) as pool:
                npm = None if "NPM-inlog" in missing else pool.submit(
                    attempt, lambda: Npm(cfg["npm_url"], cfg["npm_email"], cfg["npm_password"]).read())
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
                if npm and npm.result():
                    data["hosts"], data["certs"] = npm.result()

        def process():
            tunnels, services = overview.build(data["domain"], data["tunnels"], data["dns"], data["apps"],
                                               data["hosts"], data["npm_address"],
                                               () if cfg["demo"] else self.paused.names() | self.stops.names()) \
                if data["domain"] else ([], [])
            certs = overview.certificates(data["certs"], data["hosts"], data["domain"])
            return {"tunnels": tunnels, "services": services, "certificates": certs,
                    "logins": None if data["logins"] is None else overview.logins(data["logins"]),
                    "attention": overview.attention(tunnels, services, certs)}

        result = attempt(process) or {"tunnels": [], "services": [], "certificates": [], "logins": None,
                                      "attention": []}
        complete = not missing and not errors
        result["policies"] = overview.policy_choices(data["policies"])
        result["stopped"] = 0 if cfg["demo"] else len(self.stops.names())
        return {**result, "domain": data["domain"], "npm_address": data["npm_address"], "demo": cfg["demo"], "missing": missing, "errors": sorted(set(errors)), "complete": complete,
                "known": {k: data[k] is not None for k in ("tunnels", "dns", "apps", "hosts", "certs", "logins")},
                "time": time.time()}
