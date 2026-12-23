"""Legt reverse proxy, tunnel, DNS en Access naast elkaar en vertaalt dat naar gewone taal."""
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from urllib.parse import urlsplit

from . import ports

CERT_WARN_DAYS = 21
TUNNEL_STATES = {"healthy": ("ok", "Verbonden"), "degraded": ("warn", "Instabiel"),
                 "down": ("bad", "Niet verbonden"), "inactive": ("warn", "Nooit verbonden")}


def in_domain(name, domain):
    return name == domain or name.endswith("." + domain)


def best_match(name, patterns):
    """Exacte naam wint van een wildcard; daarna wint het langste patroon."""
    if name in patterns:
        return name
    found = [p for p in patterns if "*" in p and fnmatchcase(name, p)]
    return max(found, key=len) if found else None


def access_destinations(app):
    if app.get("destinations"):
        return [d.get("uri") or "" for d in app["destinations"] if d.get("type", "public") == "public"]
    return app.get("self_hosted_domains") or [app.get("domain") or ""]


def policy_level(app):
    """locked = inloggen nodig, open = iedereen erin, partly = uitzonderingen, unknown."""
    policies = app.get("policies")
    if policies is None:
        return "unknown"
    level = "locked"
    for policy in policies:
        decision = policy.get("decision")
        everyone = any("everyone" in rule for rule in policy.get("include") or [])
        if decision in ("bypass", "allow") and everyone:
            return "open"
        if decision == "bypass":
            level = "partly"
    return level


def destinations(app):
    """Alle namen (met eventueel pad) waar dit inlogscherm voor staat."""
    return [u for u in (uri.lower().split("://")[-1] for uri in access_destinations(app)) if u]


def split_apps(apps):
    """({hele naam: app}, [(naam, app) met alleen een deelpad])."""
    whole, paths = {}, []
    for app in apps:
        for uri in destinations(app):
            host, _, path = uri.partition("/")
            if not host:
                continue
            if path.strip("*/"):
                paths.append((host, app))
            else:
                whole[host] = app
    return whole, paths


def protection(name, apps):
    """Beveiliging van een naam: none, locked, open, partly of unknown."""
    whole, paths = split_apps(apps)
    key = best_match(name, whole)
    level = policy_level(whole[key]) if key else "none"
    # Een uitzondering op een deelpad maakt een dichte deur deels open.
    if level == "locked" and any(best_match(name, {host}) and policy_level(app) in ("open", "partly")
                                 for host, app in paths):
        level = "partly"
    return level


def simple_policy(app):
    """De enige regel van een inlogscherm dat Gate begrijpt: toelaten op e-mailadres."""
    policies = app.get("policies") or []
    if app.get("type", "self_hosted") != "self_hosted" or len(policies) != 1:
        return None
    policy = policies[0]
    include = policy.get("include") or []
    if policy.get("decision") != "allow" or policy.get("require") or policy.get("exclude") or not include \
            or not all(set(rule) == {"email"} and (rule["email"] or {}).get("email") for rule in include):
        return None
    return policy


def usable_policy(policy):
    """Een bestaande regel die Gate aan een nieuw inlogscherm mag koppelen: toelaten, niet voor iedereen."""
    include = policy.get("include") or []
    return bool(policy.get("id")) and policy.get("decision") == "allow" and bool(include) \
        and policy.get("reusable", True) is not False and not any("everyone" in rule for rule in include)


def policy_choices(policies):
    return [{"id": p["id"], "name": p.get("name") or "Naamloos",
             "emails": [r["email"]["email"] for r in p["include"] if (r.get("email") or {}).get("email")]}
            for p in policies or [] if usable_policy(p)]


def login_info(name, apps):
    """Wat Gate met het inlogscherm van deze naam kan: new, edit of manual."""
    whole, _ = split_apps(apps)
    key = best_match(name, whole)
    if not key:
        return {"mode": "new"}
    app = whole[key]
    own = key == name
    covers = set(destinations(app))
    policy = simple_policy(app)
    if policy and policy.get("id"):  # een gedeelde regel werkt ook door op andere inlogschermen
        for other in apps:
            if any(p.get("id") == policy["id"] for p in other.get("policies") or []):
                covers.update(destinations(other) or [other.get("name") or "andere toegangscontrole"])
    info = {"mode": "edit" if policy and app.get("id") else "manual", "app_id": app.get("id"), "own": own,
            "shared": sorted(covers - {name}),
            "removable": own and bool(app.get("id")) and set(destinations(app)) == {name},
            "duration": app.get("session_duration") or "24h"}
    if policy:
        info["emails"] = sorted(rule["email"]["email"] for rule in policy["include"])
    return info


def build(domain, tunnels, dns, apps, hosts, proxy_address, paused=()):
    """Elk onderdeel mag None zijn als het niet uitgelezen kon worden."""
    routes, tunnel_cards = {}, []
    for tunnel in tunnels or []:
        state, label = TUNNEL_STATES.get(tunnel.get("status"), ("warn", "Onbekend"))
        since = tunnel.get("conns_active_at") if state in ("ok", "warn") else tunnel.get("conns_inactive_at")
        tunnel_cards.append({"name": tunnel.get("name"), "state": state, "label": label, "since": since,
                             "connections": len(tunnel.get("connections") or []),
                             "readable": tunnel.get("ingress") is not None})
        for rule in tunnel.get("ingress") or []:
            name = (rule.get("hostname") or "").lower()
            if name and in_domain(name, domain):
                routes.setdefault(name, {"service": rule.get("service", ""), "tunnel": tunnel})
    routes_known = tunnels is not None and all(t["readable"] for t in tunnel_cards)

    proxies = {}
    for host in hosts or []:
        for name in host.get("domain_names") or []:
            if in_domain(name.lower(), domain):
                proxies[name.lower()] = host

    records = {}
    for record in dns or []:
        if record.get("type") in ("A", "AAAA", "CNAME"):
            records.setdefault(record["name"].lower(), []).append(record)
    tunnel_targets = {f"{t['id']}.cfargotunnel.com" for t in tunnels or []}
    orphans = {n for n, items in records.items()
               if any(r.get("content", "").lower().endswith(".cfargotunnel.com") for r in items)}

    services = []
    off_names = {n for n in paused if in_domain(n, domain)}
    for name in sorted(set(routes) | set(proxies) | off_names | {n for n in orphans if in_domain(n, domain)}):
        problems = []  # (ernst, tekst)
        route_key = best_match(name, routes)
        route = routes.get(route_key)
        proxy = proxies.get(best_match(name, proxies))
        found = records.get(best_match(name, records), [])
        outside = bool(route)

        service = route["service"] if route else ""
        target = urlsplit(service)
        try:
            port = target.port or {"https": 443, "http": 80}.get(target.scheme)
        except ValueError:
            port = None
        via_proxy = bool(proxy_address) and target.hostname == proxy_address and port in ports.KNOWN
        off = name in off_names and not outside and routes_known  # door Gate uitgezet

        if proxy is not None:
            enabled = bool(proxy.get("enabled"))
            meta = proxy.get("meta") or {}
            online, cert_missing = meta.get("nginx_online"), bool(meta.get("cert_missing"))
            proxy_state = "ok" if enabled and online is not False and not cert_missing else "bad"
            if outside and via_proxy and not enabled:
                problems.append(("bad", "Uitgeschakeld in Gate en daardoor niet extern bereikbaar."))
            elif enabled and online is False:
                problems.append(("bad", "Nginx weigert deze host. Controleer het IP-adres of de hostnaam."))
            if enabled and cert_missing:
                problems.append(("bad", "Het certificaat ontbreekt, https werkt niet. Gate vraagt het opnieuw aan."))
        elif hosts is None:
            proxy_state = "unknown"
        elif outside and not via_proxy:
            proxy_state = "skip"
        else:
            proxy_state = "bad" if outside else "none"
            if outside:
                problems.append(("bad", "De tunnel stuurt dit naar Gate, maar daar bestaat geen reverse proxy."))

        if dns is None or (outside and tunnels is None):
            dns_state = "unknown"
        elif outside:
            wanted = f"{route['tunnel']['id']}.cfargotunnel.com"
            if any(r.get("content", "").lower() == wanted and r.get("proxied") for r in found):
                dns_state = "ok"
            else:
                dns_state = "bad"
                problems.append(("bad", "DNS-record wijst niet goed naar de tunnel." if found
                                 else "Er is geen DNS-record voor deze naam."))
        elif off:
            dns_state = "none"
        elif routes_known and name in orphans:
            dns_state = "bad"
            problems.append(("warn", "DNS-record zonder tunnelroute: het wijst naar de tunnel, maar er is geen route voor deze naam."
                             if any(r.get("content", "").lower() in tunnel_targets for r in records[name])
                             else "DNS-record naar een tunnel die niet meer bestaat."))
        else:
            dns_state = "unknown" if not routes_known and name in orphans else "none"

        tunnel_state = "ok" if outside else "none" if routes_known else "unknown"
        lock = None
        if outside:
            lock = "unknown" if apps is None else protection(name, apps)
            if lock == "none":
                problems.insert(0, ("bad", "Extern bereikbaar zonder Cloudflare-toegangscontrole."))
            elif lock == "open":
                problems.insert(0, ("bad", "De toegangscontrole laat iedereen door."))
            elif lock == "partly":
                problems.append(("warn", "Heeft een uitzondering op de toegangscontrole."))

        where = "outside" if outside else "off" if off else "home" if routes_known and proxy is not None else \
            "orphan" if routes_known else "unknown"
        kind = (proxy.get("kind") or "proxy") if proxy else "proxy"
        forward = ("→ " + str(proxy.get("redirect_to"))[:80] if kind == "redirect" else "Toont een 404-pagina" if kind == "dead"
                   else f"{proxy.get('forward_host')}:{proxy.get('forward_port')}") if proxy else \
            (service if outside and not via_proxy else "")
        login = None if apps is None or "*" in name else login_info(name, apps)
        own = proxies.get(name)
        editable = None if own is None else {
            "kind": own.get("kind") or "proxy", "redirect_to": own.get("redirect_to") or "",
            "keep_path": own.get("keep_path") is not False,
            "host": own.get("forward_host"), "port": own.get("forward_port"),
            "scheme": own.get("forward_scheme") or "http", "websockets": bool(own.get("allow_websocket_upgrade")),
            "certificate": own.get("certificate_id") or 0,
            "others": sorted(d for d in own.get("domain_names") or [] if d.lower() != name)}
        services.append({"proxy": editable, "login": login, "host": name, "label": name[:-len(domain) - 1] or name, "where": where,
                         "rproxy": proxy_state, "exact": name in routes, "tunnel": tunnel_state, "dns": dns_state, "lock": lock, "forward": forward,
                         "websockets": bool(proxy.get("allow_websocket_upgrade")) if proxy else None,
                         "cert_missing": bool(proxy and proxy.get("enabled") and (proxy.get("meta") or {}).get("cert_missing")),
                         "problems": [{"level": level, "text": text} for level, text in problems]})
    return tunnel_cards, services


def certificates(certs, hosts, domain, now=None):
    """Certificaten die bij het domein horen of in gebruik zijn."""
    now = now or datetime.now(timezone.utc)
    used = {h.get("certificate_id") for h in hosts or [] if h.get("enabled")}
    result = []
    for cert in certs or []:
        names = cert.get("domain_names") or []
        if cert.get("id") not in used and not any(in_domain(n.lower().removeprefix("*."), domain) for n in names):
            continue
        try:
            expires = datetime.fromisoformat(str(cert.get("expires_on")).replace("Z", "+00:00"))
        except ValueError:
            continue
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        days = int((expires - now).total_seconds() // 86400)
        result.append({"id": cert.get("id"), "name": cert.get("nice_name") or ", ".join(names), "domains": names, "days": days,
                       "expires": expires.date().isoformat(), "in_use": cert.get("id") in used,
                       "state": "bad" if days < 0 else "warn" if days < CERT_WARN_DAYS else "ok"})
    return sorted(result, key=lambda c: (not c["in_use"], c["days"]))


def logins(entries):
    return [{"time": e.get("created_at"), "email": e.get("user_email") or "Onbekend", "app": e.get("app_domain") or "",
             "allowed": bool(e.get("allowed")), "action": e.get("action") or "login",
             "ip": e.get("ip_address") or ""} for e in entries]


def attention(tunnels, services, certs):
    items = [{"level": t["state"], "title": f"Tunnel {t['name']}", "text": t["label"] + "."}
             for t in tunnels if t["state"] != "ok"]
    items += [{"level": "warn", "title": f"Tunnel {t['name']}",
               "text": "Routes zijn niet uit te lezen (tunnel met eigen configuratiebestand)."}
              for t in tunnels if not t["readable"]]
    items += [{"level": p["level"], "title": s["host"], "text": p["text"]} for s in services for p in s["problems"]]
    items += [{"level": c["state"], "title": f"Certificaat {c['name']}",
               "text": "Is verlopen." if c["days"] < 0 else f"Verloopt over {c['days']} dagen."}
              for c in certs if c["state"] != "ok" and c["in_use"]]
    return sorted(items, key=lambda i: i["level"] != "bad")
