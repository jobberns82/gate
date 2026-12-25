"""Passkeys (WebAuthn). Alleen de openbare sleutel wordt bewaard; de geheime sleutel blijft op het apparaat."""
import base64, hashlib, hmac, json, os, secrets, struct, threading, time
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from .auth import write_private

VALID = 300
ALGOS = {-7: ec.EllipticCurvePublicKey, -257: rsa.RSAPublicKey, -8: ed25519.Ed25519PublicKey}


class PasskeyError(ValueError):
    pass


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64(text):
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)) if isinstance(text, str) else b""
    except ValueError:
        return b""


class Passkeys:
    def __init__(self, path):
        self.path, self.lock, self.key, self.used = path, threading.Lock(), secrets.token_bytes(32), {}
        self.data = {"user": "", "keys": []}
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data.get("keys"), list):
                self.data = data
        except FileNotFoundError:
            pass
        except (OSError, ValueError, AttributeError) as e:
            print(f"{path} is niet leesbaar ({e}). Inloggen met een passkey kan niet; het wachtwoord werkt wel.", flush=True)

    def _save(self):
        if self.data["keys"]:
            write_private(self.path, self.data)
        elif os.path.exists(self.path):
            os.remove(self.path)

    def _sign(self, kind, head):
        return hmac.new(self.key, kind.encode() + b"|" + head, hashlib.sha256).digest()

    # Een verzoek is ondertekend en verloopt vanzelf; alleen gebruikte verzoeken worden onthouden.
    def challenge(self, kind="login"):
        head = secrets.token_bytes(16) + struct.pack(">Q", int(time.time()) + VALID)
        return b64(head + self._sign(kind, head))

    def _challenge_ok(self, kind, value):
        raw, now = unb64(value), time.time()
        self.used = {k: v for k, v in self.used.items() if v > now}
        return (len(raw) == 56 and hmac.compare_digest(raw[24:], self._sign(kind, raw[:24]))
                and struct.unpack(">Q", raw[16:24])[0] >= now and raw not in self.used)

    def _client(self, raw, type_, kind):
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        if not isinstance(data, dict) or data.get("type") != type_ or data.get("crossOrigin") is True:
            raise PasskeyError("Ongeldig antwoord.")
        if not self._challenge_ok(kind, data.get("challenge")):
            raise PasskeyError("Dit verzoek is verlopen. Probeer het opnieuw.")
        return data

    @staticmethod
    def _auth(raw, host):
        if len(raw) < 37 or not hmac.compare_digest(raw[:32], hashlib.sha256(host.encode()).digest()):
            raise PasskeyError("Deze passkey hoort bij een ander adres.")
        if raw[32] & 5 != 5:  # aanwezig, en gecontroleerd met Face ID, Touch ID of toegangscode
            raise PasskeyError("Het apparaat heeft je niet gecontroleerd.")
        return struct.unpack(">I", raw[33:37])[0]

    def has(self, host):
        return any(k["host"] == host for k in self.data["keys"])

    def list(self):
        return [{"id": k["id"], "naam": k["name"], "adres": k["host"], "gemaakt": k["created"]} for k in self.data["keys"]]

    def start(self, name):
        """Pas aanroepen als het wachtwoord opnieuw is gecontroleerd."""
        with self.lock:
            if len(self.data["keys"]) >= 20:
                raise PasskeyError("Verwijder eerst een oude passkey.")
            self.data["user"] = self.data["user"] or b64(secrets.token_bytes(16))
            return {"challenge": self.challenge("new"), "userId": self.data["user"], "user": name,
                    "algos": list(ALGOS), "bekend": [k["id"] for k in self.data["keys"]]}

    def add(self, body, origin):
        with self.lock:
            data = self._client(unb64(body.get("client")), "webauthn.create", "new")
            url = urlsplit(origin or "")
            if data.get("origin") != origin or not (url.scheme == "https" or url.hostname == "localhost"):
                raise PasskeyError("Passkeys werken alleen via je https-adres.")
            auth, id_ = unb64(body.get("auth")), unb64(body.get("id"))
            count = self._auth(auth, url.hostname)
            if (not auth[32] & 64 or len(auth) < 55 or not id_ or struct.unpack(">H", auth[53:55])[0] != len(id_)
                    or auth[55:55 + len(id_)] != id_):
                raise PasskeyError("Ongeldige passkey.")
            alg, public = body.get("alg"), unb64(body.get("sleutel"))
            try:
                ok = isinstance(serialization.load_der_public_key(public), ALGOS[alg])
            except (ValueError, KeyError, TypeError):
                ok = False
            if not ok:
                raise PasskeyError("Dit soort passkey wordt niet ondersteund.")
            if any(k["id"] == b64(id_) for k in self.data["keys"]):
                raise PasskeyError("Deze passkey staat er al.")
            self.used[unb64(data["challenge"])] = time.time() + VALID
            self.data["keys"].append({"id": b64(id_), "key": b64(public), "alg": alg, "host": url.hostname, "origin": origin,
                                      "count": count, "name": str(body.get("naam") or "").strip()[:40] or "Passkey",
                                      "created": int(time.time() * 1000)})
            self._save()

    def clear(self):
        with self.lock:
            self.data = {"user": "", "keys": []}
            self._save()

    def remove(self, id_):
        with self.lock:
            left = [k for k in self.data["keys"] if k["id"] != id_]
            if len(left) == len(self.data["keys"]):
                raise PasskeyError("Deze passkey bestaat niet meer.")
            self.data["keys"] = left
            self._save()

    def verify(self, body):
        """Klopt de passkey niet, dan volgt een PasskeyError."""
        with self.lock:
            entry = next((k for k in self.data["keys"] if k["id"] == b64(unb64(body.get("id")))), None)
            if not entry:
                raise PasskeyError("Deze passkey is hier niet bekend.")
            client, auth = unb64(body.get("client")), unb64(body.get("auth"))
            data = self._client(client, "webauthn.get", "login")
            if data.get("origin") != entry["origin"]:
                raise PasskeyError("Deze passkey hoort bij een ander adres.")
            count = self._auth(auth, entry["host"])
            key, sign = serialization.load_der_public_key(unb64(entry["key"])), unb64(body.get("handtekening"))
            message = auth + hashlib.sha256(client).digest()
            try:
                if entry["alg"] == -7:
                    key.verify(sign, message, ec.ECDSA(hashes.SHA256()))
                elif entry["alg"] == -257:
                    key.verify(sign, message, padding.PKCS1v15(), hashes.SHA256())
                else:
                    key.verify(sign, message)
            except InvalidSignature:
                raise PasskeyError("De passkey klopt niet.") from None
            if (count or entry["count"]) and count <= entry["count"]:
                raise PasskeyError("Deze passkey is mogelijk gekopieerd en wordt geweigerd.")
            self.used[unb64(data["challenge"])] = time.time() + VALID
            if count:
                entry["count"] = count
                self._save()
