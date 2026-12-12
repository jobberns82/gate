"""Back-up en herstel van de instellingen en proxy hosts. Nooit het wachtwoord of de Cloudflare-token."""
from datetime import datetime, timezone

from .clients import ApiError
from .engine import check_host

FORMAT = "gate-backup"
SETTINGS = ("domain", "server_ip", "cert_email", "acme_staging", "ignored")


def make(version, config, engine):
    data = config.get()
    return {"format": FORMAT, "version": 1, "gate": version,
            "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "settings": {k: data.get(k) for k in SETTINGS}, "hosts": engine.export()}


def parse(raw):
    """Geeft (instellingen, hosts) terug, of een ApiError met uitleg als het bestand niet klopt."""
    if not isinstance(raw, dict) or raw.get("format") != FORMAT or not isinstance(raw.get("version"), int):
        raise ApiError("Dit is geen back-upbestand van Gate.")
    if raw["version"] > 1:
        raise ApiError("Deze back-up komt van een nieuwere versie van Gate. Werk Gate eerst bij.")
    settings, hosts = raw.get("settings"), raw.get("hosts")
    if not isinstance(settings, dict) or not isinstance(hosts, list) or len(hosts) > 500:
        raise ApiError("Het back-upbestand is onvolledig.")
    settings = {k: v for k, v in settings.items() if k in SETTINGS}
    try:
        ids, names, checked = set(), set(), []
        for host in hosts:
            number = int(host["id"])
            new = {**check_host(host), "id": number}
            if number in ids or names & set(new["domain_names"]):
                raise ValueError
            ids.add(number)
            names |= set(new["domain_names"])
            checked.append(new)
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ApiError("Het back-upbestand bevat een ongeldige of dubbele proxy host.") from None
    return settings, checked
