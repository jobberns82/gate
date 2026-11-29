"""Praat met Cloudflare en Nginx Proxy Manager.

Wijzigen gebeurt alleen via de functies die actions.py aanroept.
"""
import json, os, urllib.error, urllib.request
from urllib.parse import urlencode

CF_API = os.environ.get("CF_API", "https://api.cloudflare.com/client/v4")


class ApiError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Een doorverwijzing volgen zou het token naar een ander adres kunnen sturen."""
    def redirect_request(self, *args):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _reason(error):
    """De uitleg die Cloudflare of NPM bij een fout meestuurt, ingekort."""
    try:
        body = json.loads(error.read(20_000))
        found = (body.get("errors") or [None])[0] or body.get("error") or {}
        return str(found.get("message") or "")[:200]
    except Exception:
        return ""


def _request(url, headers=None, body=None, method=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method, headers={
        "Accept": "application/json", "Content-Type": "application/json", "User-Agent": "gate", **(headers or {})})
    try:
        with _opener.open(request, timeout=15) as response:
            return json.loads(response.read(5_000_000))
    except urllib.error.HTTPError as e:
        reason = _reason(e)
        raise ApiError(f"antwoordde met fout {e.code}{': ' + reason if reason else ''}.", e.code) from None
    except (urllib.error.URLError, OSError):
        raise ApiError("is niet bereikbaar.") from None
    except ValueError:
        raise ApiError("gaf een onleesbaar antwoord. Klopt het adres?") from None


class Cloudflare:
    def __init__(self, token):
        self.headers = {"Authorization": f"Bearer {token}"}

    def get(self, path, permission, **query):
        return self.call("GET", path + (f"?{urlencode(query)}" if query else ""), permission)

    def call(self, method, path, permission, body=None):
        try:
            answer = _request(f"{CF_API}{path}", self.headers, body, method)
        except ApiError as e:
            if e.status in (401, 403):
                raise ApiError(f"Cloudflare weigert dit. Controleer of het token het recht “{permission}” heeft.",
                               e.status) from None
            raise ApiError(f"Cloudflare {e}", e.status) from None
        if not isinstance(answer, dict) or not answer.get("success"):
            raise ApiError("Cloudflare gaf geen geldig antwoord.")
        return answer

    def pages(self, path, permission, **query):
        items = []
        for page in range(1, 21):
            answer = self.get(path, permission, page=page, per_page=50, **query)
            batch = answer.get("result") or []
            items += batch
            total = (answer.get("result_info") or {}).get("total_pages")
            if not batch or (page >= total if total else len(batch) < 50):
                return items
        raise ApiError("Cloudflare gaf meer pagina's dan verwacht.")

    def zone(self, domain):
        found = self.get("/zones", "Zone: Zone: Read", name=domain).get("result") or []
        if not found:
            raise ApiError(f"Cloudflare kent {domain} niet met dit token. Controleer het domein en de zone van het token.")
        return found[0]["id"], found[0]["account"]["id"]

    def dns_records(self, zone):
        return self.pages(f"/zones/{zone}/dns_records", "Zone: DNS: Read")

    def tunnels(self, account):
        permission = "Account: Cloudflare Tunnel: Read"
        tunnels = self.pages(f"/accounts/{account}/cfd_tunnel", permission, is_deleted="false")
        for tunnel in tunnels:
            config = self.tunnel_config(account, tunnel["id"])
            tunnel["ingress"] = None if config is None else config.get("ingress") or []
        return tunnels

    def tunnel_config(self, account, tunnel):
        result = self.get(f"/accounts/{account}/cfd_tunnel/{tunnel}/configurations",
                          "Account: Cloudflare Tunnel: Read").get("result")
        return (result or {}).get("config")

    def put_tunnel_config(self, account, tunnel, config):
        self.call("PUT", f"/accounts/{account}/cfd_tunnel/{tunnel}/configurations",
                  "Account: Cloudflare Tunnel: Edit", {"config": config})

    def create_dns(self, zone, name, target):
        return self.call("POST", f"/zones/{zone}/dns_records", "Zone: DNS: Edit",
                         {"type": "CNAME", "name": name, "content": target, "proxied": True})["result"]["id"]

    def delete_dns(self, zone, record):
        self.call("DELETE", f"/zones/{zone}/dns_records/{record}", "Zone: DNS: Edit")

    def revoke(self, account, email):
        self.call("POST", f"/accounts/{account}/access/organizations/revoke_user",
                  "Account: Access: Organizations Revoke", {"email": email})

    def access_apps(self, account):
        return self.pages(f"/accounts/{account}/access/apps", "Account: Access: Apps and Policies: Read")

    def access(self, method, account, path, body=None):
        """Eén inlogscherm of regel lezen of wijzigen."""
        level = "Read" if method == "GET" else "Edit"
        return self.call(method, f"/accounts/{account}/access/{path}",
                         f"Account: Access: Apps and Policies: {level}", body).get("result")

    def access_policies(self, account):
        return self.pages(f"/accounts/{account}/access/policies", "Account: Access: Apps and Policies: Read")

    def logins(self, account):
        return self.get(f"/accounts/{account}/access/logs/access_requests",
                        "Account: Access: Audit Logs: Read", limit=50, direction="desc").get("result") or []


class Npm:
    def __init__(self, url, email, password):
        self.url, self.email, self.password, self.headers = url, email, password, None

    def login(self):
        try:
            answer = _request(f"{self.url}/api/tokens", body={"identity": self.email, "secret": self.password})
        except ApiError as e:
            if e.status in (400, 401, 403):
                raise ApiError("NPM weigert de inlog. Controleer e-mailadres en wachtwoord.", e.status) from None
            raise ApiError(f"NPM {e}", e.status) from None
        if isinstance(answer, dict) and answer.get("requires_2fa"):
            raise ApiError("Dit NPM-account heeft tweestapsverificatie. Maak voor Gate een eigen account zonder.")
        if not isinstance(answer, dict) or not answer.get("token"):
            raise ApiError("NPM gaf geen sleutel terug.")
        self.headers = {"Authorization": f"Bearer {answer['token']}"}

    def call(self, method, path, denied, body=None):
        if self.headers is None:
            self.login()
        try:
            return _request(f"{self.url}/api/nginx{path}", self.headers, body, method)
        except ApiError as e:
            if e.status == 403:
                raise ApiError(denied, 403) from None
            raise ApiError(f"NPM {e}", e.status) from None

    def read(self):
        """Geeft (proxy hosts, certificaten)."""
        denied = "Het NPM-account mag proxy hosts of certificaten niet bekijken."
        return self.call("GET", "/proxy-hosts", denied), self.call("GET", "/certificates", denied)

    def create_host(self, host):
        return self.call("POST", "/proxy-hosts", "Het NPM-account mag niets aanmaken. Zet Proxy Hosts op Manage.",
                         host)["id"]

    def update_host(self, number, fields):
        self.call("PUT", f"/proxy-hosts/{int(number)}",
                  "Het NPM-account mag niets wijzigen. Zet Proxy Hosts op Manage.", fields)

    def delete_host(self, number):
        self.call("DELETE", f"/proxy-hosts/{int(number)}",
                  "Het NPM-account mag niets verwijderen. Zet Proxy Hosts op Manage.")
