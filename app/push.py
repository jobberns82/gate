"""Web push: VAPID (RFC 8292) en versleuteling (RFC 8291). Overgenomen uit Watt."""
import base64, http.client, json, os, struct, threading, time
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .auth import write_private

# Alleen de meldingsdiensten van bekende browsers, zodat de server nergens anders heen gestuurd kan worden.
SERVICES = ("fcm.googleapis.com", ".push.apple.com", ".push.services.mozilla.com", ".notify.windows.com")
CONTACT = "https://github.com/jobberns82/gate"
MAX_DEVICES = 10


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64(text):
    return base64.urlsafe_b64decode(str(text) + "=" * (-len(str(text)) % 4))


def _point(public):
    return public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def _derive(secret, salt, info, length):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(secret)


def encrypt(payload, p256dh, auth, salt=None, private=None):
    """salt en private worden alleen door de test met het voorbeeld uit de RFC meegegeven."""
    receiver = unb64(p256dh)
    private = private or ec.generate_private_key(ec.SECP256R1())
    sender = _point(private.public_key())
    shared = private.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), receiver))
    salt = salt or os.urandom(16)
    key = _derive(shared, unb64(auth), b"WebPush: info\0" + receiver + sender, 32)
    content_key = _derive(key, salt, b"Content-Encoding: aes128gcm\0", 16)
    nonce = _derive(key, salt, b"Content-Encoding: nonce\0", 12)
    body = AESGCM(content_key).encrypt(nonce, payload + b"\x02", None)
    return salt + struct.pack(">IB", 4096, len(sender)) + sender + body


def vapid_header(endpoint, private):
    url = urlsplit(endpoint)
    head = b64(json.dumps({"typ": "JWT", "alg": "ES256"}).encode())
    claims = b64(json.dumps({"aud": f"{url.scheme}://{url.netloc}", "exp": int(time.time()) + 12 * 3600,
                             "sub": CONTACT}).encode())
    r, s = decode_dss_signature(private.sign(f"{head}.{claims}".encode(), ec.ECDSA(hashes.SHA256())))
    signature = b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    return f"vapid t={head}.{claims}.{signature}, k={b64(_point(private.public_key()))}"


def check_subscription(sub):
    try:
        endpoint, keys = str(sub["endpoint"]), sub["keys"]
        url = urlsplit(endpoint)
        host = url.hostname or ""
        if url.scheme != "https" or url.port not in (None, 443) or len(endpoint) > 1000 \
                or not any(host == s or (s.startswith(".") and host.endswith(s)) for s in SERVICES):
            raise ValueError
        p256dh, auth = str(keys["p256dh"]), str(keys["auth"])
        if len(unb64(auth)) != 16:
            raise ValueError
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), unb64(p256dh))
    except (KeyError, TypeError, ValueError):
        raise ValueError("Dit apparaat kan niet worden aangemeld voor meldingen.")
    return {"endpoint": endpoint, "keys": {"p256dh": p256dh, "auth": auth}}


class Push:
    def __init__(self, path):
        self.path, self.lock = path, threading.Lock()
        data = {}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        if "key" in data:
            self.private = serialization.load_pem_private_key(data["key"].encode(), None)
        else:
            self.private = ec.generate_private_key(ec.SECP256R1())
        self.subs = data.get("subs", [])
        if "key" not in data:
            self._save()

    @property
    def public_key(self):
        return b64(_point(self.private.public_key()))

    def _save(self):
        pem = self.private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()).decode()
        write_private(self.path, {"key": pem, "subs": self.subs})

    def subscribe(self, sub):
        sub = check_subscription(sub)
        with self.lock:
            others = [s for s in self.subs if s["endpoint"] != sub["endpoint"]]
            self.subs = (others + [sub])[-MAX_DEVICES:]
            self._save()

    def unsubscribe(self, endpoint):
        with self.lock:
            self.subs = [s for s in self.subs if s["endpoint"] != endpoint]
            self._save()

    def _post(self, sub, body):
        url = urlsplit(sub["endpoint"])
        conn = http.client.HTTPSConnection(url.hostname, timeout=15)
        try:
            conn.request("POST", url.path + (f"?{url.query}" if url.query else ""), body, {
                "Authorization": vapid_header(sub["endpoint"], self.private), "Content-Encoding": "aes128gcm",
                "Content-Type": "application/octet-stream", "TTL": "7200", "Urgency": "normal"})
            return conn.getresponse().status
        finally:
            conn.close()

    def send(self, title, text, only=None):
        """Verstuurt naar alle apparaten (of alleen naar `only`). Geeft het aantal geslaagde."""
        payload = json.dumps({"title": title, "body": text}).encode()
        sent = 0
        for sub in [s for s in list(self.subs) if only in (None, s["endpoint"])]:
            try:
                status = self._post(sub, encrypt(payload, sub["keys"]["p256dh"], sub["keys"]["auth"]))
            except (OSError, http.client.HTTPException, ValueError):
                continue
            if status in (404, 410):  # het apparaat bestaat niet meer
                self.unsubscribe(sub["endpoint"])
            elif status < 300:
                sent += 1
        return sent
