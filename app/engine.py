"""De eigen reverse proxy van Gate: proxy hosts bewaren, Nginx-config schrijven en Nginx herladen.

Elke wijziging wordt eerst met `nginx -t` gecontroleerd in een aparte map (proef/). Pas na goedkeuring
komt de config in de map die Nginx echt gebruikt (hosts/). Daar staat dus altijd een werkende config.
"""
import json, logging, os, re, shutil, subprocess, threading

from .auth import write_private
from .certs import Certs, wildcard_covers
from .clients import ApiError

log = logging.getLogger("gate")
NAME = re.compile(r"(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}")
TARGET = re.compile(r"[A-Za-z0-9._-]{1,253}")
TO = re.compile(r"https?://([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(:[0-9]{1,5})?")
KINDS = ("proxy", "redirect", "dead")
FIELDS = ("forward_host", "forward_port", "forward_scheme", "certificate_id", "ssl_forced", "http2_support",
          "allow_websocket_upgrade", "enabled", "redirect_to", "keep_path")

MAIN = """worker_processes auto;
pid {run}/nginx.pid;
error_log /dev/stderr warn;
events {{ worker_connections 1024; }}
http {{
    access_log off;
    include /etc/nginx/mime.types;
    server_tokens off;
    client_max_body_size 0;
    proxy_http_version 1.1;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    map $http_upgrade $connection_upgrade {{ default upgrade; '' close; }}
    server {{ listen 80 default_server; return 444; }}
    include {root}/{folder}/*.conf;
}}
"""

HOST = """server {{
    listen 80;
    server_name {name};
{plain}}}
"""
SECURE = """server {{
    listen 443 ssl{http2_listen};
{http2_line}    server_name {name};
    ssl_certificate {cert}/fullchain.pem;
    ssl_certificate_key {cert}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
{upstream}}}
"""
UPSTREAM = """    location / {{
        proxy_pass {scheme}://{host}:{port};
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
{websocket}{verify}    }}
"""
REDIRECT = "    return 301 https://$host$request_uri;\n"
# Vangnet voor https: een onbekende naam krijgt niets. Zonder dit blok geeft Nginx de eerste dienst uit de lijst.
# Het certificaat is dat van de eerste dienst, zodat verbindingen zonder servernaam (SNI) blijven werken.
UNKNOWN = """server {{
    listen 443 ssl{http2_listen} default_server;
{http2_line}    ssl_certificate {cert}/fullchain.pem;
    ssl_certificate_key {cert}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    return 444;
}}
"""


def clean_target(value):
    """Het adres waarheen een doorverwijzing wijst: http(s)://naam, eventueel met poort, zonder pad."""
    target = str(value or "").strip().rstrip("/")
    if not TO.fullmatch(target):
        raise ValueError("Vul een adres in waarheen wordt doorgestuurd, bijvoorbeeld https://nieuw.voorbeeld.nl.")
    return target


def check_host(host):
    """Controleert en normaliseert één host (proxy, doorverwijzing of 404). Niets uit de invoer komt ongecontroleerd in de config."""
    kind = host.get("kind") or "proxy"
    if kind not in KINDS:
        raise ValueError("Onbekend soort host.")
    names = [str(n).lower() for n in host.get("domain_names") or []]
    if not names or not all(NAME.fullmatch(n) for n in names):
        raise ValueError("Vul een geldige naam in, bijvoorbeeld app.voorbeeld.nl.")
    common = {"domain_names": names, "kind": kind, "certificate_id": int(host.get("certificate_id") or 0),
              "ssl_forced": bool(host.get("ssl_forced")), "http2_support": bool(host.get("http2_support")),
              "enabled": host.get("enabled") is not False}
    if kind == "redirect":
        return {**common, "redirect_to": clean_target(host.get("redirect_to")), "keep_path": host.get("keep_path") is not False}
    if kind == "dead":
        return common
    target = str(host.get("forward_host") or "")
    if not TARGET.fullmatch(target):
        raise ValueError("Vul bij het IP-adres alleen een adres of hostnaam in.")
    port = host.get("forward_port")
    if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
        raise ValueError("Vul de poort van de app in, bijvoorbeeld 8080.")
    scheme = host.get("forward_scheme") or "http"
    if scheme not in ("http", "https"):
        raise ValueError("Kies http of https.")
    return {**common, "forward_host": target, "forward_port": port, "forward_scheme": scheme,
            "allow_websocket_upgrade": bool(host.get("allow_websocket_upgrade"))}


class Engine:
    def __init__(self, data_dir, run=None):
        self.root = os.path.join(data_dir, "nginx")
        self.path = os.path.join(data_dir, "hosts.json")
        self.lock = threading.RLock()
        self.certs = Certs(data_dir)
        self.run = run or self._run
        self.process = None
        self.refused = set()  # nummers van hosts die Nginx bij het starten weigerde; de rest draait gewoon
        self._modern = None
        self.hosts = []
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                self.hosts = json.load(f)["hosts"]

    # --- lezen ---
    def read(self):
        """Geeft (proxy hosts, certificaten), in dezelfde vorm als Gate altijd gebruikte."""
        with self.lock:
            return [dict(h, meta={"nginx_online": h["id"] not in self.refused, "cert_missing": self._cert_missing(h)})
                    for h in self.hosts], self.certs.listing()

    def _cert_missing(self, host):
        """Er hoort een certificaat bij, maar het bestand is er niet: https werkt dan niet voor deze host."""
        return bool(host["enabled"] and host["certificate_id"] and not self.certs.path(host["certificate_id"]))

    def missing_certs(self):
        with self.lock:
            return [h for h in self.hosts if self._cert_missing(h)]

    # --- wijzigen ---
    def create_host(self, host):
        with self.lock:
            new = check_host(host)
            taken = {n for h in self.hosts for n in h["domain_names"]}
            if taken & set(new["domain_names"]):
                raise ApiError("Deze naam bestaat al.")
            new["id"] = max([h["id"] for h in self.hosts] + [0]) + 1
            self._apply([*self.hosts, new])
            return new["id"]

    def export(self):
        with self.lock:
            return [dict(h) for h in self.hosts]

    def replace_hosts(self, hosts):
        """Zet de hele lijst in één keer terug, met dezelfde controle en terugdraaien als elke andere wijziging."""
        with self.lock:
            self._apply([{**check_host(h), "id": int(h["id"])} for h in hosts])

    def update_host(self, number, fields):
        with self.lock:
            found = next((h for h in self.hosts if h["id"] == int(number)), None)
            if found is None:
                raise ApiError("Deze proxy host bestaat niet meer.")
            changes = {k: v for k, v in fields.items() if k in FIELDS}
            new = {**check_host({**found, **changes}), "id": found["id"]}
            self._apply([new if h is found else h for h in self.hosts])

    def delete_host(self, number):
        with self.lock:
            self._apply([h for h in self.hosts if h["id"] != int(number)])

    # --- Nginx ---
    def config(self, hosts):
        """Geeft {bestandsnaam: inhoud}. Een host zonder bestaand certificaat blijft zonder https werken."""
        files, fallback = {}, None
        for host in hosts:
            if not host["enabled"]:
                continue
            name = " ".join(host["domain_names"])
            cert = self.certs.path(host["certificate_id"]) if host["certificate_id"] else None
            kind = host.get("kind") or "proxy"
            if kind == "redirect":
                upstream = f"    return 301 {host['redirect_to']}{'$request_uri' if host.get('keep_path', True) else ''};\n"
            elif kind == "dead":
                upstream = "    return 404;\n"
            else:
                upstream = UPSTREAM.format(
                    scheme=host["forward_scheme"], host=host["forward_host"], port=host["forward_port"],
                    websocket=("        proxy_set_header Upgrade $http_upgrade;\n"
                               "        proxy_set_header Connection $connection_upgrade;\n"
                               if host["allow_websocket_upgrade"] else ""),
                    verify=("        proxy_ssl_server_name on;\n        proxy_ssl_verify off;\n"
                            if host["forward_scheme"] == "https" else ""))
            secure = bool(cert)
            text = HOST.format(name=name, plain=REDIRECT if secure and host["ssl_forced"] else upstream)
            if secure:
                modern = self.modern()
                tls = {"cert": cert, "http2_listen": "" if modern or not host["http2_support"] else " http2",
                       "http2_line": "    http2 on;\n" if modern and host["http2_support"] else ""}
                text += SECURE.format(name=name, upstream=upstream, **tls)
                fallback = fallback or tls
            files[f"{host['id']}.conf"] = text
        if fallback:
            files["onbekend.conf"] = UNKNOWN.format(**fallback)
        return files

    def modern(self):
        """Nginx 1.25.1 en nieuwer kent `http2 on;`. Oudere versies krijgen de oude schrijfwijze."""
        if self._modern is None:
            self._modern = True
            if shutil.which("nginx"):
                found = subprocess.run(["nginx", "-v"], capture_output=True, text=True).stderr
                match = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", found)
                if match:
                    self._modern = tuple(int(x) for x in match.groups()) >= (1, 25, 1)
        return self._modern

    def _accepts(self, hosts):
        """Controleert een config zonder de draaiende config aan te raken. Geeft (goed, uitleg)."""
        self._write(hosts, "proef")
        return self.run("-t")

    def _write(self, hosts, folder="hosts"):
        folder = os.path.join(self.root, folder)
        os.makedirs(folder, exist_ok=True)
        for old in os.listdir(folder):
            os.remove(os.path.join(folder, old))
        for name, text in self.config(hosts).items():
            with open(os.path.join(folder, name), "w", encoding="utf-8") as f:
                f.write(text)

    def _main(self, folder="hosts"):
        os.makedirs(os.path.join(self.root, "run"), exist_ok=True)
        path = os.path.join(self.root, "nginx.conf" if folder == "hosts" else f"{folder}.conf")
        with open(path, "w", encoding="utf-8") as f:
            f.write(MAIN.format(root=self.root, run=os.path.join(self.root, "run"), folder=folder))
        return path

    def _run(self, *args):
        """Voert nginx uit. Zonder nginx (bijvoorbeeld bij testen) wordt de controle overgeslagen."""
        if shutil.which("nginx") is None:
            return True, ""
        done = subprocess.run(["nginx", "-c", self._main("proef" if "-t" in args else "hosts"), *args], capture_output=True, text=True, timeout=30)
        return done.returncode == 0, (done.stderr or done.stdout).strip()

    def _apply(self, hosts):
        """Controleert, schrijft en herlaadt. Bij een fout is er niets veranderd."""
        self._require_running()
        old, old_refused, refused = self.hosts, self.refused, set()
        ok, why = self._accepts(hosts)
        if not ok and old_refused:  # een al geweigerde host mag een andere wijziging niet tegenhouden
            refused = {h["id"] for h in hosts if h["id"] in old_refused and h in old}
            ok, why = self._accepts([h for h in hosts if h["id"] not in refused])
        if not ok:
            log.warning("Nginx weigerde de config: %s", why)
            raise ApiError("Nginx weigert deze instelling. Er is niets gewijzigd.")
        self._save(hosts, refused)
        try:
            self.reload()
        except ApiError:
            self._save(old, old_refused)
            raise

    def _save(self, hosts, refused):
        write_private(self.path, {"hosts": hosts})  # eerst het bestand: mislukt dat, dan verandert er niets
        self._write([h for h in hosts if h["id"] not in refused])
        self.hosts, self.refused = hosts, refused

    def healthy(self):
        """False als Nginx hoort te draaien maar gestopt is, meestal omdat poort 80 of 443 al bezet is."""
        return self.process is None or self.process.poll() is None

    def _require_running(self):
        if not self.healthy():
            raise ApiError("Nginx draait niet. Controleer of de poorten 80 en 443 vrij zijn en herstart de container.")

    def reload(self):
        if self.process is None:  # Nginx is (nog) niet gestart, bijvoorbeeld bij testen
            return
        self._require_running()
        ok, why = self.run("-s", "reload")
        if not ok:
            log.warning("Nginx herladen mislukt: %s", why)
            raise ApiError("Nginx kon niet herladen. Kijk in de logboeken van de container.")

    def start(self):
        """Start Nginx bij het opstarten van de container."""
        with self.lock:
            self.certs.relink()
            self._load()
            if shutil.which("nginx") is None:
                log.warning("Nginx is niet geïnstalleerd; Gate draait zonder reverse proxy.")
                return
            self._spawn()

    def _spawn(self):
        self.process = subprocess.Popen(["nginx", "-c", self._main(), "-g", "daemon off;"])

    def stop(self):
        """Sluit Nginx netjes af als de container stopt."""
        if self.process is None or self.process.poll() is not None:
            return
        self.process.terminate()
        try:
            self.process.wait(8)
        except subprocess.TimeoutExpired:
            self.process.kill()

    def _find_refused(self):
        """De nummers van de hosts die Nginx weigert. Zo legt één foute host de rest niet plat.

        Dat gebeurt bijvoorbeeld als de hostnaam van een app bij het opstarten nog niet te vinden is.
        """
        ok, why = self._accepts(self.hosts)
        refused = set() if ok else {h["id"] for h in self.hosts if not self._accepts([h])[0]}
        if not ok and refused != self.refused:
            log.error("Nginx weigert een deel van de opgeslagen config: %s", why)
        if not ok and not self._accepts([h for h in self.hosts if h["id"] not in refused])[0]:
            refused = {h["id"] for h in self.hosts}  # ligt niet aan één host: liever zonder diensten starten dan niet
        return refused

    def _load(self):
        self.refused = self._find_refused()
        self._write([h for h in self.hosts if h["id"] not in self.refused])

    def retry(self):
        """Herstelt zelf wat kan: een gestopte Nginx, of hosts die eerder geweigerd zijn
        (bijvoorbeeld omdat hun hostnaam toen nog niet te vinden was)."""
        with self.lock:
            if not self.healthy():
                log.error("Nginx was gestopt en wordt opnieuw gestart")
                self._load()
                self._spawn()
            elif self.refused and self._find_refused() != self.refused:
                self._load()
                self.reload()

    def replace_test_certs(self, config):
        """Vervangt testcertificaten door echte en herlaadt Nginx als er iets veranderd is."""
        self.merge_certs(config)  # eerst samenvoegen, zodat niet elke losse naam een echt certificaat krijgt
        done = self.certs.replace_test(config)
        if done:
            self.reload()
        return done

    def merge_certs(self, config):
        """Zet hosts met een eigen certificaat over op het wildcardcertificaat van het domein.

        Ontbreekt het certificaat van een host in het domein, dan wordt het opnieuw aangevraagd.
        Geeft de namen van de bijgewerkte certificaten. Mislukt het aanvragen, dan verandert er niets.
        """
        domain = (config.get("domain") or "").lower()
        if not (domain and config.get("cf_token") and config.get("cert_email")):
            return []
        with self.lock:
            work = self._single(domain) or self._lost(domain)
        if not work:
            return []
        number = self.certs.issue(domain, config)  # kan een minuut duren: dus niet met het slot vast
        with self.lock:
            single, lost = self._single(domain), self._lost(domain)  # intussen kan er iets veranderd zijn
            moved = {i for ids in single.values() for i in ids} | lost | {h["id"] for h in self.hosts
                                                                        if h["certificate_id"] == number}
            if not moved:
                return []
            self._apply([dict(h, certificate_id=number) if h["id"] in moved else h for h in self.hosts])
            used = {os.path.basename(self.certs.path(h["certificate_id"]) or "") for h in self.hosts}
        for lineage in single:  # certbot buiten het slot, anders wacht het overzicht erop
            if lineage not in used:
                self.certs.delete(lineage)
        return sorted(single) or [domain]

    def _lost(self, domain):
        """De nummers van hosts in het domein waarvan het certificaat ontbreekt."""
        return {h["id"] for h in self.hosts if self._cert_missing(h)
                and all(wildcard_covers(n, domain) for n in h["domain_names"])}

    def _single(self, domain):
        """Per certificaat de hosts in het domein die een eigen certificaat hebben (en dus kunnen samenvoegen)."""
        single = {}
        for host in self.hosts:
            path = self.certs.path(host["certificate_id"]) if host["certificate_id"] else None
            lineage = os.path.basename(path) if path else None
            if lineage and lineage != domain and wildcard_covers(lineage, domain) \
                    and all(wildcard_covers(n, domain) for n in host["domain_names"]):
                single.setdefault(lineage, []).append(host["id"])
        return single

    def issue(self, name, config):
        """Vraagt een certificaat aan voor één naam. Geeft het nummer van het certificaat."""
        return self.certs.issue(name, config)
