"""Haalt alles op. Lukt één onderdeel niet, dan blijft de rest zichtbaar."""
import logging, threading, time
from urllib.parse import urlsplit

from . import demo, overview
from .clients import ApiError, Cloudflare, Npm

log = logging.getLogger("gate")
CACHE_SECONDS, FRESH_SECONDS = 60, 5


class Collector:
    def __init__(self, config, paused, stops):
        self.config, self.paused, self.stops = config, paused, stops
        self.lock, self.cache = threading.Lock(), None

    def clear(self):
        with self.lock:
            self.cache = None

    def get(self, refresh=False):
        with self.lock:
            limit = FRESH_SECONDS if refresh else CACHE_SECONDS
            if self.cache is None or time.time() - self.cache["time"] >= limit:
                self.cache = self.collect()
            return self.cache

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
            if cfg["domain"] and cfg["cf_token"]:
                cf = Cloudflare(cfg["cf_token"])
                ids = attempt(lambda: cf.zone(cfg["domain"]))
                if ids:
                    zone, account = ids
                    data["tunnels"] = attempt(lambda: cf.tunnels(account))
                    data["dns"] = attempt(lambda: cf.dns_records(zone))
                    data["apps"] = attempt(lambda: cf.access_apps(account))
                    data["logins"] = attempt(lambda: cf.logins(account))
                    data["policies"] = attempt(lambda: cf.access_policies(account))
            if "NPM-inlog" not in missing:
                npm = attempt(lambda: Npm(cfg["npm_url"], cfg["npm_email"], cfg["npm_password"]).read())
                if npm:
                    data["hosts"], data["certs"] = npm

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
        return {**result, "domain": data["domain"], "npm_address": data["npm_address"], "demo": cfg["demo"], "missing": missing, "errors": errors, "complete": complete,
                "known": {k: data[k] is not None for k in ("tunnels", "dns", "apps", "hosts", "certs", "logins")},
                "time": time.time()}
