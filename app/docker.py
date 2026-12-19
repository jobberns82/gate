"""Leest de draaiende containers uit Docker, zodat een container te kiezen is in plaats van een adres in te typen."""
import http.client, json, os, socket

SOCKET = os.environ.get("DOCKER_SOCKET", "/var/run/docker.sock")
OWN = "gate"  # Gate laat zichzelf niet in de lijst zien


class _Unix(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=5)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.sock.connect(self.path)


def read(path=SOCKET):
    """De ruwe lijst van Docker, of None als Docker niet bereikbaar is."""
    if not os.path.exists(path):
        return None
    connection = _Unix(path)
    try:
        connection.request("GET", "/containers/json")
        response = connection.getresponse()
        return json.loads(response.read(5_000_000)) if response.status == 200 else None
    except (OSError, ValueError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def containers(raw, server_ip):
    """Per container: naam, welke poorten bereikbaar zijn en welk adres daarbij hoort. Containers op het hostnetwerk staan er zonder poort bij."""
    result = []
    for item in raw or []:
        name = ((item.get("Names") or ["/"])[0]).lstrip("/")
        if not name or name == OWN or item.get("State") != "running":
            continue
        ports = {}
        for port in item.get("Ports") or []:
            if port.get("Type") == "tcp" and port.get("PublicPort"):
                ports[port["PublicPort"]] = {"port": port["PublicPort"], "private": port.get("PrivatePort"),
                                             "address": server_ip}
        if not ports:
            networks = (item.get("NetworkSettings") or {}).get("Networks") or {}
            address = next((n.get("IPAddress") for n in networks.values() if n.get("IPAddress")), None)
            for port in item.get("Ports") or []:
                if address and port.get("Type") == "tcp" and port.get("PrivatePort"):
                    ports[port["PrivatePort"]] = {"port": port["PrivatePort"], "private": port["PrivatePort"],
                                                  "address": address}
        host_mode = (item.get("HostConfig") or {}).get("NetworkMode") == "host"
        if ports or (host_mode and server_ip):  # hostnetwerk: Docker kent de poort niet, het adres is dat van de server
            result.append({"name": name, "image": (item.get("Image") or "").split("@")[0],
                           "ports": sorted(ports.values(), key=lambda p: p["port"]), "address": server_ip if not ports else None})
    return sorted(result, key=lambda c: c["name"].lower())


def coverage(found, hosts):
    """Zet bij elke container welke proxy host er al naartoe wijst, en of er geen toegang is ingesteld."""
    for container in found:
        container["hosts"] = sorted({n for h in hosts or [] for n in h.get("domain_names") or []
                                     if any(h.get("forward_port") == p["port"] and h.get("forward_host") == p["address"]
                                            for p in container["ports"])})
        container["covered"] = bool(container["hosts"])
    return found
