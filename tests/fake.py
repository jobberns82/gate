"""Verzonnen gegevens om Gate te bekijken zonder koppelingen."""
from datetime import datetime, timedelta, timezone

DOMAIN, PROXY = "voorbeeld.nl", "192.0.2.10"
TUNNEL = "11111111-2222-3333-4444-555555555555"


def data():
    now = datetime.now(timezone.utc)
    stamp = lambda **ago: (now - timedelta(**ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    route = lambda n: {"hostname": f"{n}.{DOMAIN}", "service": f"https://{PROXY}:443"}
    tunnels = [{"id": TUNNEL, "name": "Thuis", "status": "healthy", "conns_active_at": stamp(days=6),
                "connections": [{}] * 4,
                "ingress": [route(n) for n in ("fotos", "films", "files", "status", "test")]
                + [{"service": "http_status:404"}]}]
    dns = [{"type": "CNAME", "name": f"{n}.{DOMAIN}", "content": f"{TUNNEL}.cfargotunnel.com", "proxied": True}
           for n in ("fotos", "films", "files", "status", "oud")]
    allow = {"decision": "allow", "include": [{"email": {"email": "jij@voorbeeld.nl"}}]}
    apps = [{"id": f"app-{n}", "type": "self_hosted", "domain": f"{n}.{DOMAIN}", "session_duration": "24h",
             "policies": [{**allow, "id": f"regel-{n}", "reusable": True, "precedence": 1}]}
            for n in ("fotos", "films", "files", "test")]
    hosts = [{"domain_names": [f"{n}.{DOMAIN}"], "enabled": True, "certificate_id": 1, "forward_host": PROXY,
              "forward_port": port, "allow_websocket_upgrade": n != "films", "meta": {"nginx_online": True}}
             for n, port in (("fotos", 2342), ("films", 8096), ("files", 8081), ("status", 8090), ("server", 82))]
    policies = [{"id": "regel-thuis", "name": "Thuisgebruikers", "reusable": True, **allow}]
    certs = [{"id": 1, "nice_name": f"*.{DOMAIN}", "domain_names": [f"*.{DOMAIN}"],
              "expires_on": stamp(days=-64)}]
    log = [{"created_at": stamp(**ago), "user_email": mail, "app_domain": f"{app}.{DOMAIN}", "allowed": ok,
            "action": "login", "ip_address": "203.0.113.7"}
           for ago, mail, app, ok in (({"hours": 1}, "jij@voorbeeld.nl", "fotos", True),
                                      ({"hours": 9}, "onbekend@example.com", "files", False),
                                      ({"days": 2}, "jij@voorbeeld.nl", "films", True))]
    return {"domain": DOMAIN, "proxy_address": PROXY, "tunnels": tunnels, "dns": dns, "apps": apps, "policies": policies,
            "hosts": hosts, "certs": certs, "logins": log,
            "containers": [{"name": "fotos", "image": "photoprism", "ports": [{"port": 2342, "private": 2342, "address": PROXY}]},
                           {"name": "notities", "image": "notes", "ports": [{"port": 8123, "private": 80, "address": PROXY}]}]}
