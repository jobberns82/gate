"""Tweestapsverificatie met een code uit een authenticator-app (TOTP, RFC 6238).
Staat los van het wachtwoord in tfa.json. Een onleesbaar bestand wordt nooit behandeld als 'staat uit'."""
import base64, hashlib, hmac, json, os, secrets, struct, threading, time

from .auth import write_private

STEP, DEVICE_DAYS = 30, 30
ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"


def code_for(secret, step):
    key = base64.b32decode(secret)
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[19] & 15
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def normalize(code):
    return "".join(c for c in str(code or "").lower() if c.isalnum())


def digest(code):
    return hashlib.sha256(normalize(code).encode()).hexdigest()


class Tfa:
    def __init__(self, path):
        self.path, self.lock, self.pending, self.data = path, threading.Lock(), None, None
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
                if not data["secret"] or not isinstance(data["herstel"], list) or not data["key"]:
                    raise ValueError("onvolledig")
                self.data = data
            except (OSError, ValueError, KeyError, TypeError) as e:
                raise SystemExit(f"{path} is niet leesbaar ({e}). Verwijder het bestand om tweestapsverificatie "
                                 "uit te zetten. Gestopt.")

    @property
    def enabled(self):
        return self.data is not None

    def _step(self, secret, code, last):
        """Tijdstap als de code klopt en nog niet gebruikt is, anders 0."""
        text = "".join(str(code or "").split())
        if len(text) != 6 or not text.isdigit():
            return 0
        now = int(time.time() // STEP)
        for step in (now - 1, now, now + 1):
            if step > last and hmac.compare_digest(code_for(secret, step), text):
                return step
        return 0

    def check(self, code):
        """Code of herstelcode. Een code werkt één keer, een herstelcode ook."""
        with self.lock:
            if not self.data:
                return True
            step = self._step(self.data["secret"], code, self.data.get("last", 0))
            if step:
                self.data["last"] = step
                write_private(self.path, self.data)
                return True
            if len(normalize(code)) == 10 and digest(code) in self.data["herstel"]:
                self.data["herstel"].remove(digest(code))
                write_private(self.path, self.data)
                return True
            return False

    def start(self):
        with self.lock:
            if self.data:
                raise ValueError("Tweestapsverificatie staat al aan.")
            self.pending = base64.b32encode(secrets.token_bytes(20)).decode()
            return self.pending

    def enable(self, code):
        with self.lock:
            if self.data:
                raise ValueError("Tweestapsverificatie staat al aan.")
            if not self.pending:
                raise ValueError("Begin opnieuw met instellen.")
            step = self._step(self.pending, code, 0)
            if not step:
                return None
            raw = ["".join(secrets.choice(ALPHABET) for _ in range(10)) for _ in range(8)]
            self.data = {"secret": self.pending, "last": step, "key": secrets.token_hex(32),
                         "v": secrets.token_hex(6), "herstel": [digest(c) for c in raw]}
            self.pending = None
            write_private(self.path, self.data)
            return [c[:5] + "-" + c[5:] for c in raw]

    def disable(self):
        with self.lock:
            self.data = None
            if os.path.exists(self.path):
                os.remove(self.path)

    def device_cookie(self):
        """Onthoud dit apparaat: ondertekend en gekoppeld aan deze keer aanzetten."""
        until = int(time.time()) + DEVICE_DAYS * 86400
        body = f"{self.data['v']}.{until}"
        return f"{body}.{hmac.new(bytes.fromhex(self.data['key']), body.encode(), hashlib.sha256).hexdigest()}"

    def device_ok(self, value):
        if not self.data or not value:
            return False
        try:
            version, until, sign = value.split(".")
            good = hmac.new(bytes.fromhex(self.data["key"]), f"{version}.{until}".encode(), hashlib.sha256).hexdigest()
            return hmac.compare_digest(sign, good) and version == self.data["v"] and int(until) > time.time()
        except ValueError:
            return False
