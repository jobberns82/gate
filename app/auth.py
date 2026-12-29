"""Inloggen met één wachtwoord. Alleen een controlegetal van het wachtwoord wordt bewaard."""
import hashlib, hmac, json, os, secrets, threading, time

SESSION_SECONDS = 90 * 86400
MIN_LENGTH = 8
WINDOW, PER_CLIENT, TOTAL = 15 * 60, 5, 30  # mislukte pogingen per kwartier


class AuthError(ValueError):
    pass


class NeedCode(AuthError):
    """Wachtwoord klopt, nu nog de code uit de authenticator-app."""


def write_private(path, data):
    """Schrijft JSON in één keer weg, alleen leesbaar voor de eigenaar."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())  # na stroomuitval nooit een leeg bestand
    os.replace(tmp, path)


def _hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1).hex()


def _key(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Auth:
    def __init__(self, path, tfa=None):
        self.path, self.lock, self.fails, self.tfa = path, threading.Lock(), [], tfa
        self.data = {"salt": "", "hash": "", "sessions": {}}
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                self.data.update(json.load(f))

    @property
    def configured(self):
        return bool(self.data["hash"])

    def _store(self, password):
        if not isinstance(password, str) or not MIN_LENGTH <= len(password) <= 200:
            raise AuthError(f"Kies een wachtwoord van minstens {MIN_LENGTH} tekens.")
        salt = secrets.token_bytes(16)
        self.data = {"salt": salt.hex(), "hash": _hash(password, salt), "sessions": {}}

    def _session(self):
        token, now = secrets.token_urlsafe(32), time.time()
        live = sorted(((k, v) for k, v in self.data["sessions"].items() if v > now), key=lambda i: i[1])[-19:]
        self.data["sessions"] = {**dict(live), _key(token): now + SESSION_SECONDS}
        write_private(self.path, self.data)
        return token

    def _guard(self, client):
        now = time.time()
        self.fails = [f for f in self.fails if now - f[0] < WINDOW]
        if len(self.fails) >= TOTAL or sum(f[1] == client for f in self.fails) >= PER_CLIENT:
            raise AuthError("Te veel mislukte pogingen. Wacht een kwartier.")

    def _fail(self, client, message):
        self.fails.append((time.time(), client))
        raise AuthError(message)

    def _verify(self, password, client):
        self._guard(client)
        if not (isinstance(password, str) and len(password) <= 200 and hmac.compare_digest(
                _hash(password, bytes.fromhex(self.data["salt"])), self.data["hash"])):
            self._fail(client, "Wachtwoord onjuist.")

    def setup(self, password):
        with self.lock:
            if self.configured:
                raise AuthError("Er is al een wachtwoord ingesteld.")
            self._store(password)
            return self._session()

    def login(self, password, client, code=None, device=None):
        with self.lock:
            if not self.configured:
                raise AuthError("Stel eerst een wachtwoord in.")
            self._verify(password, client)
            if self.tfa and self.tfa.enabled and not self.tfa.device_ok(device):
                if not code:
                    raise NeedCode("Vul de code uit je authenticator-app in.")
                if not self.tfa.check(code):
                    self._fail(client, "De code klopt niet. Probeer de nieuwe code.")
            return self._session()

    def verify(self, password, client):
        """Wachtwoord opnieuw controleren, om een passkey toe te voegen."""
        with self.lock:
            self._verify(password, client)

    def login_passkey(self, passkeys, body, client):
        """Het apparaat controleert Face ID, Touch ID of de toegangscode, dus er is geen aparte code nodig."""
        with self.lock:
            if not self.configured:
                raise AuthError("Stel eerst een wachtwoord in.")
            self._guard(client)
            try:
                passkeys.verify(body)
            except ValueError as e:
                self._fail(client, str(e))
            return self._session()

    def confirm(self, password, code, client):
        """Wachtwoord en code opnieuw controleren, bijvoorbeeld om tweestapsverificatie uit te zetten."""
        with self.lock:
            self._verify(password, client)
            if not self.tfa.check(code):
                self._fail(client, "Wachtwoord of code klopt niet.")

    def change(self, old, new, client):
        """Nieuw wachtwoord. Alle andere apparaten worden uitgelogd."""
        with self.lock:
            self._verify(old, client)
            self._store(new)
            return self._session()

    def check(self, token):
        return bool(token) and self.data["sessions"].get(_key(token), 0) > time.time()

    def logout(self, token):
        with self.lock:
            if token and self.data["sessions"].pop(_key(token), None):
                write_private(self.path, self.data)
