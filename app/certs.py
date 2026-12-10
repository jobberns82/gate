"""Certificaten van Let's Encrypt via de DNS-controle van Cloudflare (certbot).

Zo is geen poort naar buiten nodig, ook niet voor diensten die alleen thuis bereikbaar zijn.
"""
import logging, os, re, shutil, subprocess, threading, zlib
from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from .clients import ApiError

log = logging.getLogger("gate")
NAME = re.compile(r"(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}")


def number(name):
    """Een vast, positief nummer per certificaat, afgeleid van de naam."""
    return zlib.crc32(name.encode()) & 0x7FFFFFFF or 1


class Certs:
    def __init__(self, data_dir):
        self.base = os.path.join(data_dir, "letsencrypt")
        self.live = os.path.join(self.base, "live")
        self.credentials = os.path.join(data_dir, "cloudflare.ini")
        self.lock = threading.Lock()

    def _lineages(self):
        try:
            return sorted(d for d in os.listdir(self.live) if os.path.isfile(os.path.join(self.live, d, "cert.pem")))
        except FileNotFoundError:
            return []

    def path(self, certificate_id):
        """Map met fullchain.pem en privkey.pem, of None als dit certificaat niet (meer) bestaat."""
        for name in self._lineages():
            if number(name) == certificate_id:
                return os.path.join(self.live, name)
        return None

    def listing(self):
        result = []
        for name in self._lineages():
            try:
                with open(os.path.join(self.live, name, "cert.pem"), "rb") as f:
                    cert = x509.load_pem_x509_certificate(f.read())
                names = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME) \
                    .value.get_values_for_type(x509.DNSName)
                test = "STAGING" in cert.issuer.rfc4514_string().upper()
                expires = cert.not_valid_after_utc.astimezone(timezone.utc)
            except (OSError, ValueError, x509.ExtensionNotFound):
                log.warning("Certificaat %s is onleesbaar", name)
                continue
            result.append({"id": number(name), "nice_name": name + (" (test)" if test else ""),
                           "domain_names": names, "expires_on": expires.isoformat(), "test": test})
        return result

    def _certbot(self, *args, timeout=600):
        if shutil.which("certbot") is None:
            raise ApiError("Certbot is niet geïnstalleerd in deze container.")
        done = subprocess.run(["certbot", *args, "--non-interactive", "--config-dir", self.base,
                               "--work-dir", os.path.join(self.base, "work"),
                               "--logs-dir", os.path.join(self.base, "logs")],
                              capture_output=True, text=True, timeout=timeout)
        if done.returncode != 0:
            log.warning("Certbot mislukt: %s", (done.stdout + done.stderr)[-1500:])
            raise ApiError("Het certificaat aanvragen is niet gelukt. Controleer het token (recht Zone DNS Edit) en "
                           "het e-mailadres. Details staan in de logboeken van de container.")

    def _credentials(self, token):
        fd = os.open(self.credentials, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(f"dns_cloudflare_api_token = {token}\n")

    def issue(self, name, config):
        """Vraagt een certificaat aan, of geeft het bestaande terug. Geeft het nummer."""
        if not NAME.fullmatch(name) or name.startswith("*"):
            raise ApiError("Deze naam is niet geschikt voor een certificaat.")
        if not config.get("cert_email"):
            raise ApiError("Vul bij Instellingen een e-mailadres in voor Let's Encrypt.")
        if not config.get("cf_token"):
            raise ApiError("Vul bij Instellingen eerst het Cloudflare-token in.")
        with self.lock:
            if os.path.isfile(os.path.join(self.live, name, "cert.pem")):
                return number(name)
            self._credentials(config["cf_token"])
            args = ["certonly", "--agree-tos", "-m", config["cert_email"], "--dns-cloudflare",
                    "--dns-cloudflare-credentials", self.credentials, "--dns-cloudflare-propagation-seconds", "30",
                    "--cert-name", name, "-d", name]
            if config.get("acme_staging"):
                args.append("--staging")
            self._certbot(*args)
            return number(name)

    def renew(self, config):
        """Vernieuwt certificaten die bijna verlopen. True als er iets is vernieuwd."""
        if not config.get("cf_token") or not self._lineages():
            return False
        with self.lock:
            before = {c["id"]: c["expires_on"] for c in self.listing()}
            self._credentials(config["cf_token"])
            self._certbot("renew", "--quiet")
            return before != {c["id"]: c["expires_on"] for c in self.listing()}
