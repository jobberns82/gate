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


def wildcard_covers(name, domain):
    """True als het wildcardcertificaat van het domein deze naam dekt: het domein zelf of één niveau eronder."""
    domain = (domain or "").lower()
    if not domain or not name:
        return False
    return name == domain or (name.endswith("." + domain) and "." not in name[:-len(domain) - 1])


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
            shown = "*." + name if "*." + name in names else name
            result.append({"id": number(name), "nice_name": shown + (" (test)" if test else ""), "lineage": name,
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

    def _obtain(self, lineage, names, config, replace=False):
        self._credentials(config["cf_token"])
        args = ["certonly", "--agree-tos", "-m", config["cert_email"], "--dns-cloudflare",
                "--dns-cloudflare-credentials", self.credentials, "--dns-cloudflare-propagation-seconds", "30",
                "--cert-name", lineage]
        for name in names:
            args += ["-d", name]
        if config.get("acme_staging"):
            args.append("--staging")
        if replace:  # een testcertificaat vervangen door een echt certificaat onder dezelfde naam
            args.append("--force-renewal")
        self._certbot(*args)

    def _is_test(self, lineage):
        return any(c["lineage"] == lineage and c["test"] for c in self.listing())

    def plan(self, name, config):
        """Welk certificaat bij deze naam hoort: (naam van het certificaat, namen erop).

        Namen in het domein delen één wildcardcertificaat (het domein en *.domein). Zo komen niet alle
        subdomeinen in de openbare certificaatlogs en is er maar één certificaat te vernieuwen.
        """
        domain = (config.get("domain") or "").lower()
        if wildcard_covers(name, domain):
            return domain, [domain, "*." + domain]
        return name, [name]

    def issue(self, name, config):
        """Vraagt een certificaat aan, of geeft het bestaande terug. Geeft het nummer.

        Voor namen in het domein is dat het wildcardcertificaat (zie plan()).

        Staat Gate niet meer op testcertificaten en is het bestaande certificaat een testcertificaat,
        dan wordt het vervangen door een echt certificaat. Het nummer blijft gelijk, dus hosts blijven werken.
        """
        if not NAME.fullmatch(name) or name.startswith("*"):
            raise ApiError("Deze naam is niet geschikt voor een certificaat.")
        if not config.get("cert_email"):
            raise ApiError("Vul bij Instellingen een e-mailadres in voor Let's Encrypt.")
        if not config.get("cf_token"):
            raise ApiError("Vul bij Instellingen eerst het Cloudflare-token in.")
        lineage, names = self.plan(name, config)
        with self.lock:
            exists = os.path.isfile(os.path.join(self.live, lineage, "cert.pem"))
            if exists and (config.get("acme_staging") or not self._is_test(lineage)):
                return number(lineage)
            self._obtain(lineage, names, config, replace=exists)
            return number(lineage)

    def replace_test(self, config):
        """Vervangt alle testcertificaten door echte, als Gate niet meer op testcertificaten staat.

        Geeft de namen van de vervangen certificaten. Mislukt er één, dan blijft het testcertificaat staan.
        """
        if config.get("acme_staging") or not config.get("cf_token") or not config.get("cert_email"):
            return []
        done = []
        with self.lock:
            for cert in self.listing():
                if not cert["test"]:
                    continue
                try:
                    self._obtain(cert["lineage"], cert["domain_names"], config, replace=True)
                    done.append(cert["lineage"])
                except ApiError:
                    log.warning("Testcertificaat %s kon niet worden vervangen", cert["lineage"])
        return done

    def delete(self, lineage):
        """Verwijdert een certificaat dat nergens meer gebruikt wordt."""
        if lineage in self._lineages():
            with self.lock:
                self._certbot("delete", "--cert-name", lineage)

    def renew(self, config):
        """Vernieuwt certificaten die bijna verlopen. True als er iets is vernieuwd."""
        if not config.get("cf_token") or not self._lineages():
            return False
        with self.lock:
            before = {c["id"]: c["expires_on"] for c in self.listing()}
            self._credentials(config["cf_token"])
            self._certbot("renew", "--quiet")
            return before != {c["id"]: c["expires_on"] for c in self.listing()}
