"""Kijkt op de achtergrond of er iets te melden valt en verstuurt pushmeldingen."""
import json, logging, os, threading, time

from .auth import write_private

log = logging.getLogger("gate")
INTERVAL = 120
DAY = 86400
TYPES = {"denied": True, "tunnel": True, "open": True, "cert": True, "down": True, "success": False}
# soort -> (zo lang moet het spelen, pas na zo lang opnieuw melden)
RULES = {"tunnel": (240, DAY), "open": (110, 7 * DAY), "cert": (0, 3 * DAY), "down": (0, DAY)}
KEEP_LOGINS = 500


def conditions(data):
    """Toestanden die nu spelen: {sleutel: tekst}. Alleen voor onderdelen die echt gelezen zijn."""
    known, found = data["known"], {}
    if known["tunnels"]:
        for t in data["tunnels"]:
            if t["state"] == "bad":
                found[f"tunnel:{t['name']}"] = f"Tunnel {t['name']} is niet verbonden."
    if known["tunnels"] and known["apps"]:
        for s in data["services"]:
            if s["where"] == "outside" and s["lock"] in ("none", "open"):
                found[f"open:{s['host']}"] = f"{s['host']} is extern bereikbaar zonder beveiliging."
    for s in data["services"]:
        if s.get("down"):
            found[f"down:{s['host']}"] = f"{s['host']} reageert niet meer."
    lost = [s["host"] for s in data["services"] if s.get("cert_missing")]
    if lost:
        found["cert:missing"] = f"Certificaat ontbreekt. Geen https voor {lost[0]}" + \
            (f" en {len(lost) - 1} andere." if len(lost) > 1 else ".")
    if known["certs"] and known["hosts"]:
        for c in data["certificates"]:
            if c["in_use"] and c["state"] != "ok":
                found[f"cert:{c['id']}"] = (f"Certificaat {c['name']} is verlopen." if c["days"] < 0
                                            else f"Certificaat {c['name']} verloopt over {c['days']} dagen.")
    return found


def login_key(entry):
    return f"{entry['time']}|{entry['email']}|{entry['app']}|{int(entry['allowed'])}"


def login_texts(entries, types):
    texts = []
    for allowed, kind, single, many in ((False, "denied", "Geweigerde inlog", "geweigerde inlogpogingen"),
                                        (True, "success", "Ingelogd", "geslaagde inlogs")):
        found = [e for e in entries if e["allowed"] is allowed and e["action"] == "login"]
        if not types[kind] or not found:
            continue
        last = found[0]
        who = f"{last['email']} bij {last['app'] or 'onbekende dienst'}" + (f" ({last['ip']})" if last["ip"] else "")
        texts.append(f"{single}: {who}." if len(found) == 1 else f"{len(found)} {many}, laatste: {who}.")
    return texts


class Notifier:
    def __init__(self, path, config, collector, push):
        self.path, self.config, self.collector, self.push = path, config, collector, push
        self.lock = threading.Lock()
        self.data = {"types": dict(TYPES), "seen": None, "active": {}, "sent": {}}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.data.update(json.load(f))

    def types(self):
        return {**TYPES, **self.data["types"]}

    def set_types(self, chosen):
        if not isinstance(chosen, dict):
            raise ValueError("Ongeldige invoer.")
        with self.lock:
            self.data["types"] = {**self.types(), **{k: v is True for k, v in chosen.items() if k in TYPES}}
            write_private(self.path, self.data)

    def check(self, now=None):
        """Eén ronde. Wat niet verstuurd kon worden, komt de volgende ronde opnieuw."""
        now = now or time.time()
        cfg = self.config.get()
        if not cfg["domain"] or not cfg["cf_token"] or not self.push.subs:
            if self.data["seen"] is not None or self.data["active"]:
                with self.lock:  # zonder ontvanger later niet alles van vroeger alsnog melden
                    self.data.update(seen=None, active={}, sent={})
                    write_private(self.path, self.data)
            return []
        data = self.collector.update(INTERVAL - 20)
        with self.lock:
            types, texts, due = self.types(), [], []
            found = conditions(data)
            active = {k: self.data["active"].get(k, now) for k in found}
            # Wat nu niet gelezen kon worden, blijft staan zoals het was.
            if not data["complete"]:
                active = {**self.data["active"], **active}
            sent = {k: v for k, v in self.data["sent"].items() if k in active}
            for key, text in found.items():
                kind = key.partition(":")[0]
                hold, repeat = RULES[kind]
                if types[kind] and now - active[key] >= hold and now - sent.get(key, 0) >= repeat:
                    due.append(key)
                    texts.append(text)
            seen, logins = self.data["seen"], data["logins"]
            if logins is not None:
                if seen is not None:
                    texts += login_texts([e for e in logins if login_key(e) not in set(seen)], types)
                keys = [login_key(e) for e in logins]
                new_seen = list(dict.fromkeys(keys + (seen or [])))[:KEEP_LOGINS]
            else:
                new_seen = seen
            delivered = True
            if texts:
                more = f"\nEn nog {len(texts) - 3} meldingen." if len(texts) > 3 else ""
                delivered = self.push.send("Gate", "\n".join(texts[:3]) + more) > 0
            if delivered:
                sent.update({key: now for key in due})
                seen = new_seen
            self.data.update(seen=seen, active=active, sent=sent)
            write_private(self.path, self.data)
            return texts if delivered else []

    def run(self):
        while True:
            try:
                self.check()
            except Exception:
                log.exception("Controle voor pushmeldingen mislukt")
            time.sleep(INTERVAL)
