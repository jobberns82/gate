"""Leest de proxy hosts uit een bestaande Nginx Proxy Manager. Alleen lezen: er wordt nooit iets teruggeschreven."""
import json, os, sqlite3
from urllib.parse import quote

PATH = os.environ.get("NPM_DATABASE", "/npm/database.sqlite")
QUERY = ("SELECT domain_names, forward_scheme, forward_host, forward_port, certificate_id, ssl_forced, "
         "http2_support, allow_websocket_upgrade, enabled FROM proxy_host WHERE is_deleted = 0")


def available(path=None):
    return os.path.isfile(path or PATH)


def read(path=None):
    """Een lijst met proxy hosts in de vorm die Gate gebruikt. Lukt lezen niet, dan een ValueError met uitleg."""
    path = path or PATH
    try:
        connection = sqlite3.connect(f"file:{quote(path)}?mode=ro", uri=True, timeout=5)
        try:
            rows = connection.execute(QUERY).fetchall()
        finally:
            connection.close()
    except sqlite3.Error:
        raise ValueError("Gate kan de NPM-database niet lezen. Klopt de gekoppelde map?") from None
    hosts = []
    for names, scheme, target, port, certificate, forced, http2, sockets, enabled in rows:
        try:
            names = [str(n).lower() for n in json.loads(names)]
        except (TypeError, ValueError):
            continue
        hosts.append({"domain_names": names, "forward_scheme": scheme if scheme in ("http", "https") else "http",
                      "forward_host": str(target), "forward_port": port, "had_certificate": bool(certificate),
                      "ssl_forced": bool(forced), "http2_support": bool(http2),
                      "allow_websocket_upgrade": bool(sockets), "enabled": bool(enabled)})
    return hosts
