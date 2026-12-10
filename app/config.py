"""Instellingen. Tokens en wachtwoorden gaan nooit terug naar de browser."""
import json, os, re, threading
from .auth import write_private

DEFAULTS = {"demo": False, "domain": "", "cf_token": "", "server_ip": "", "cert_email": "", "acme_staging": False, "ignored": []}
SECRETS = ("cf_token",)


def _domain(value):
    value = value.lower().strip(".")
    if value and not re.fullmatch(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}", value):
        raise ValueError("Vul je domein in als voorbeeld.nl, zonder https://.")
    return value


def _server_ip(value):
    if value and not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", value):
        raise ValueError("Vul het IP-adres van je server in, bijvoorbeeld 192.168.1.10.")
    return value


def _email(value):
    if value and not re.fullmatch(r"[^@\s]{1,100}@[a-z0-9-]+(\.[a-z0-9-]+)+", value.lower()):
        raise ValueError("Vul een geldig e-mailadres in.")
    return value.lower()


class Config:
    def __init__(self, path):
        self.path, self.lock = path, threading.Lock()
        self.data = dict(DEFAULTS)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.data.update(json.load(f))

    def get(self):
        return dict(self.data)

    def public(self):
        data = self.get()
        for key in SECRETS:
            data[f"{key}_set"] = bool(data.pop(key))
        return data

    def update(self, changes):
        with self.lock:
            new = dict(self.data)
            if "demo" in changes:
                new["demo"] = changes["demo"] is True
            if "acme_staging" in changes:
                new["acme_staging"] = changes["acme_staging"] is True
            if "ignored" in changes:
                names = changes["ignored"]
                if not isinstance(names, list) or len(names) > 200 or not all(
                        isinstance(n, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", n) for n in names):
                    raise ValueError("Ongeldige invoer.")
                new["ignored"] = sorted(set(names))
            for key in ("domain", "cf_token", "server_ip", "cert_email"):
                value = changes.get(key)
                if value is None:
                    continue
                if not isinstance(value, str) or len(value) > 300:
                    raise ValueError("Ongeldige invoer.")
                value = value.strip()
                if key in SECRETS and not value:
                    continue  # leeg veld = bewaarde waarde houden
                if key == "domain":
                    value = _domain(value)
                if key == "server_ip":
                    value = _server_ip(value)
                if key == "cert_email":
                    value = _email(value)
                if key == "cf_token" and not re.fullmatch(r"[A-Za-z0-9_\-]{20,300}", value):
                    raise ValueError("Dit lijkt geen Cloudflare API-token.")
                new[key] = value
            write_private(self.path, new)
            self.data = new
