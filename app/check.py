"""Controleert één dienst en vertaalt de uitkomst. Leest alleen, wijzigt niets."""
import http.client, socket, ssl

from . import overview, ports
from .clients import ApiError

TIMEOUT = 6
PROXY_PORTS = {"https": ports.HTTPS, "http": ports.HTTP}


def probe(scheme, address, port, name=None, verify=False):
    """HTTP-statuscode van GET /. Met name wordt dat de Host-header en de certificaatnaam."""
    if scheme == "https":
        context = ssl.create_default_context()
        if not verify:
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    raw = socket.create_connection((address, port), timeout=TIMEOUT)
    connection = http.client.HTTPConnection(address, port, timeout=TIMEOUT)
    try:
        connection.sock = context.wrap_socket(raw, server_hostname=name or address) if scheme == "https" else raw
        connection.request("GET", "/", headers={"Host": name or f"{address}:{port}", "User-Agent": "gate"})
        return connection.getresponse().status
    finally:
        connection.close()
        raw.close()


def failure(error, where):
    if isinstance(error, socket.gaierror):
        return "warn", f"Gate kent het adres {where} niet en kan dit niet controleren."
    if isinstance(error, ConnectionRefusedError):
        return "failed", f"Op {where} luistert niets. Draait de app en klopt de poort?"
    if isinstance(error, TimeoutError):
        return "failed", f"Geen antwoord van {where}. Controleer het IP-adres en of het apparaat aan staat."
    if isinstance(error, ssl.SSLError):
        return "failed", f"De beveiligde verbinding met {where} mislukt. Klopt de keuze http of https?"
    return "failed", f"Geen goed antwoord van {where}. Klopt de keuze http of https?"


def verdict(status, what):
    if status < 400:
        return "ok", f"{what} reageert (code {status})."
    if status in (401, 403):
        return "ok", f"{what} reageert en vraagt om inloggen of weigert (code {status})."
    if status == 404:
        return "warn", f"{what} reageert, maar de startpagina bestaat niet (code 404)."
    return "failed", f"{what} geeft een fout (code {status})."


def check_app(run, host):
    scheme, address, port = host.get("forward_scheme") or "http", host.get("forward_host"), host.get("forward_port")
    where = f"{address}:{port}"
    try:
        state, text = verdict(probe(scheme, str(address), int(port)), f"De app op {where}")
    except (OSError, ValueError, http.client.HTTPException) as e:
        state, text = failure(e, where)
    run.note(text, state)


def check_proxy(run, host, proxy_address, name):
    scheme = "https" if host.get("certificate_id") else "http"
    port = PROXY_PORTS[scheme]
    try:
        try:
            status = probe(scheme, proxy_address, port, name, verify=True)
        except ssl.SSLCertVerificationError:
            run.note("Het certificaat dat Gate voor deze naam geeft, wordt niet vertrouwd.", "failed")
            status = probe(scheme, proxy_address, port, name)
        if status in (502, 503, 504):
            run.note(f"Gate kan de app niet bereiken (code {status}). Controleer poort, IP-adres en http of https.",
                     "failed")
        else:
            run.note(*reversed(verdict(status, "De weg via Gate")))
    except (OSError, ValueError, http.client.HTTPException) as e:
        state, text = failure(e, f"Gate ({proxy_address}:{port})")
        run.note(text, state)


def check_cloudflare(run, cf, domain, name, hosts, proxy_address):
    try:
        zone, account = cf.zone(domain)
        tunnels = cf.tunnels(account)
        _, services = overview.build(domain, tunnels, cf.dns_records(zone), cf.access_apps(account), hosts,
                                     proxy_address)
    except ApiError as e:
        return run.note(str(e), "warn")
    service = next((s for s in services if s["host"] == name), None)
    if not service or service["where"] != "outside":
        return run.note("Niet extern gepubliceerd via de tunnel.", "ok")
    for problem in service["problems"]:
        run.note(problem["text"], "failed" if problem["level"] == "bad" else "warn")
    if not service["problems"]:
        run.note("Tunnel, DNS en toegang zijn correct.", "ok")
    run.note("De externe bereikbaarheid kan niet vanuit het eigen netwerk worden getest.", "warn")
