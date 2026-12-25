"""Domain registration health and network hygiene for the searched domain.

- registration(): expiry, registrar, status (transfer lock) from RDAP (IANA bootstrap) or, for TLDs without RDAP
  such as many country-code domains, the registry's WHOIS server. Only dates, registrar, status codes and the registrant organisation are
  kept: names, e-mail addresses and phone numbers are dropped. (ICANN, NCSC, CIS Controls.)
- network(): IPv6 reachability in DNS for the web site and name servers, and RPKI route-origin validity of the
  networks that host the site (RIPEstat). (Internet.nl, MANRS.)
"""
import ipaddress
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import requests

from scanner import USER_AGENT

TIMEOUT = 15
WHOIS_MAX = 64 * 1024
BOOT_URL = "https://data.iana.org/rdap/dns.json"
RIPESTAT = "https://stat.ripe.net/data"
_boot = {"at": 0.0, "map": {}}
_boot_lock = threading.Lock()
_whois_servers = {}
LOCKS = ("clienttransferprohibited", "servertransferprohibited")


def _session():
    s = requests.Session()
    s.trust_env = False
    s.headers["User-Agent"] = USER_AGENT
    return s


def _finding(sev, cat, title, detail="", fix=""):
    return {"severity": sev, "category": cat, "title": title, "detail": detail, "fix": fix}


# ---------------------------------------------------------------- registration ---

def _rdap_base(tld):
    with _boot_lock:
        if time.time() - _boot["at"] > 86400 or not _boot["map"]:
            try:
                data = _session().get(BOOT_URL, timeout=TIMEOUT).json()
                _boot["map"] = {t: svc[1][0] for svc in data.get("services", []) for t in svc[0] if svc[1]}
                _boot["at"] = time.time()
            except (requests.RequestException, ValueError, IndexError):
                pass
        return _boot["map"].get(tld)


def _whois(server, query):
    with socket.create_connection((server, 43), timeout=TIMEOUT) as c:
        c.settimeout(TIMEOUT)
        c.sendall((query + "\r\n").encode("idna"))
        data = b""
        while len(data) < WHOIS_MAX:
            chunk = c.recv(4096)
            if not chunk:
                break
            data += chunk
    return data.decode("utf-8", "replace")


def _whois_server(tld):
    if tld not in _whois_servers:
        m = re.search(r"^whois:\s*(\S+)", _whois("whois.iana.org", tld), re.M)
        _whois_servers[tld] = m.group(1) if m else None
    return _whois_servers[tld]


def _date(s):
    s = (s or "").strip()
    m = re.match(r"(\d{4}-\d{2}-\d{2})", s)
    if m:
        return m.group(1)
    for fmt in ("%d-%b-%Y", "%d/%m/%Y", "%Y.%m.%d", "%d.%m.%Y"):
        try:
            return datetime.strptime(s.split()[0], fmt).strftime("%Y-%m-%d")
        except (ValueError, IndexError):
            pass
    return None


def _from_rdap(base, domain):
    r = _session().get(base.rstrip("/") + "/domain/" + domain, timeout=TIMEOUT,
                       headers={"Accept": "application/rdap+json"})
    if r.status_code == 404:
        return {"source": "RDAP", "found": False}
    r.raise_for_status()
    d = r.json()
    ev = {e.get("eventAction"): _date(e.get("eventDate")) for e in d.get("events", [])}
    registrar, org = "", ""
    for ent in d.get("entities", []):
        vcard = (ent.get("vcardArray") or [None, []])[1]
        fn = next((v[3] for v in vcard if v and v[0] == "fn"), "")
        o = next((v[3] for v in vcard if v and v[0] == "org"), "")
        if "registrar" in ent.get("roles", []):
            registrar = fn or o
        if "registrant" in ent.get("roles", []):
            org = o if isinstance(o, str) else ""
    return {"source": "RDAP", "found": True, "created": ev.get("registration"), "updated": ev.get("last changed"),
            "expires": ev.get("expiration"), "registrar": str(registrar)[:100], "registrant_org": str(org)[:100],
            "statuses": [s.replace(" ", "").lower() for s in d.get("status", [])]}


def _from_whois(server, domain):
    text = _whois(server, domain)
    if re.search(r"no match|not found|no data found|no entries found|status:\s*free", text, re.I):
        return {"source": "WHOIS", "found": False}
    def field(*names):
        for n in names:
            m = re.search(rf"^\s*{n}\s*:\s*(.+)$", text, re.I | re.M)
            if m and m.group(1).strip():
                return m.group(1).strip()
        return ""
    statuses = [s.split()[0].lower() for s in re.findall(r"^\s*(?:Domain )?Status\s*:\s*(.+)$", text, re.I | re.M)]
    return {"source": "WHOIS", "found": True,
            "created": _date(field("Creation Date", "Created", "Registered on", "Registration Time")),
            "updated": _date(field("Updated Date", "Last Updated", "Last Modified", "changed")),
            "expires": _date(field("Registry Expiry Date", "Registrar Registration Expiration Date", "Expiry Date",
                                   "Expiration Date", "Expires", "paid-till")),
            "registrar": field("Registrar", "Sponsoring Registrar")[:100],
            "registrant_org": field("Registrant Organization", "Registrant Organisation", "org")[:100],
            "statuses": statuses[:10]}


def registration(domain):
    """Registration facts for the domain (no personal contact details), or {"error": ...}."""
    tld = domain.rsplit(".", 1)[-1]
    try:
        base = _rdap_base(tld)
        if base:
            info = _from_rdap(base, domain)
        else:
            server = _whois_server(tld)
            if not server:
                return {"error": f"The .{tld} registry publishes neither RDAP nor WHOIS."}
            info = _from_whois(server, domain)
    except (requests.RequestException, OSError, ValueError, KeyError) as e:
        return {"error": f"Registration lookup failed ({type(e).__name__})."}
    if info.get("expires"):
        info["days_left"] = (datetime.strptime(info["expires"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
                             - datetime.now(timezone.utc)).days
    return info


def registration_findings(domain, info):
    out, cat = [], "Domain registration"
    if info.get("error"):
        return [_finding("info", cat, "Registration data not available", info["error"],
                         "Check the expiry date and transfer lock with the registrar.")]
    if not info.get("found"):
        return [_finding("info", cat, "The registry has no record for this domain", f"Asked by {info['source']}.", "")]
    days = info.get("days_left")
    where = f" with {info['registrar']}" if info.get("registrar") else ""
    if days is not None:
        if days < 0:
            out.append(_finding("high", cat, "Domain registration has expired",
                                f"Expired on {info['expires']} ({-days} days ago).",
                                f"Renew it with the registrar{where} immediately."))
        elif days <= 30:
            out.append(_finding("high" if days <= 14 else "medium", cat, f"Domain expires in {days} days",
                                f"Registration ends {info['expires']}. When a domain lapses the web site, email and "
                                "every sub-domain stop working, and someone else can register it.",
                                f"Renew it{where} now, and turn on auto-renew."))
        elif days <= 60:
            out.append(_finding("low", cat, f"Domain expires in {days} days", f"Registration ends {info['expires']}.",
                                f"Renew it{where} and turn on auto-renew."))
    else:
        out.append(_finding("info", cat, "Expiry date not published", f"The {info['source']} answer has no expiry date.",
                            "Check the expiry date with the registrar."))
    sts = info.get("statuses") or []
    if sts and not any(s in LOCKS for s in sts):
        gtld = info["source"] == "RDAP"
        out.append(_finding("low" if gtld else "info", cat, "No transfer lock on the domain",
                            f"Status: {', '.join(sts[:5])}. Without clientTransferProhibited the domain can be moved "
                            "to another registrar if the registrar account is compromised.",
                            "Ask the registrar to set the transfer lock (and registry lock if offered)."
                            + ("" if gtld else " Some country registries don't offer it.")))
    if info.get("updated"):
        try:
            age = (datetime.now(timezone.utc) - datetime.strptime(info["updated"], "%Y-%m-%d").replace(tzinfo=timezone.utc)).days
        except ValueError:
            age = None
        if age is not None and 0 <= age <= 14:
            out.append(_finding("info", cat, "Registration changed recently",
                                f"Last updated {info['updated']} ({age} days ago).",
                                "Confirm the change was made by your organisation (name servers, contacts or registrar)."))
    return out


# ---------------------------------------------------------------- network ---

def _resolve(name, rtype):
    import dns.resolver, dns.exception
    for server in ("8.8.8.8", "1.1.1.1"):
        try:
            res = dns.resolver.Resolver(configure=False)
            res.nameservers = [server]
            res.lifetime = 4
            return [r.to_text().rstrip(".") for r in res.resolve(name, rtype)]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except (dns.exception.DNSException, OSError):
            continue
    return []


_rpki_cache = {}


def rpki(ip):
    """{"asn", "prefix", "status": valid/invalid/unknown} for the route that carries this public IP, or None."""
    if ip in _rpki_cache and time.time() - _rpki_cache[ip][0] < 86400:
        return _rpki_cache[ip][1]
    try:
        if not ipaddress.ip_address(ip).is_global:
            return None
        s = _session()
        ni = s.get(f"{RIPESTAT}/network-info/data.json", params={"resource": ip}, timeout=TIMEOUT).json()["data"]
        if not ni.get("asns") or not ni.get("prefix"):
            return None
        asn, prefix = ni["asns"][0], ni["prefix"]
        rv = s.get(f"{RIPESTAT}/rpki-validation/data.json", params={"resource": f"AS{asn}", "prefix": prefix},
                   timeout=TIMEOUT).json()["data"]
        out = {"asn": f"AS{asn}", "prefix": prefix, "status": str(rv.get("status", "unknown")).lower()}
    except (requests.RequestException, ValueError, KeyError, TypeError):
        return None
    _rpki_cache[ip] = (time.time(), out)
    return out


def network(domain):
    out, cat, rec = [], "Network", {}
    web = [domain, "www." + domain]
    with ThreadPoolExecutor(8) as pool:
        a = dict(zip(web, pool.map(lambda n: _resolve(n, "A"), web)))
        aaaa = dict(zip(web, pool.map(lambda n: _resolve(n, "AAAA"), web)))
        ns = _resolve(domain, "NS")
        ns6 = dict(zip(ns, pool.map(lambda n: _resolve(n, "AAAA"), ns)))
        ips = sorted({ip for n in web for ip in a[n] + aaaa[n]})[:6]
        routes = dict(zip(ips, pool.map(rpki, ips)))
    rec.update(ipv6={n: aaaa[n] for n in web}, ns_ipv6={n: bool(v) for n, v in ns6.items()},
               rpki={ip: r for ip, r in routes.items() if r})
    live = [n for n in web if a[n] or aaaa[n]]
    no6 = [n for n in live if not aaaa[n]]
    if no6:
        out.append(_finding("low", cat, "Web site isn't reachable over IPv6",
                            f"No AAAA record for {', '.join(no6)}. Visitors on IPv6-only networks (common on mobile) "
                            "reach it only through translation.",
                            "Ask the hosting provider for an IPv6 address and publish an AAAA record (Internet.nl standard)."))
    if ns and not any(ns6.values()):
        out.append(_finding("info", cat, "Name servers have no IPv6",
                            f"None of {', '.join(ns[:4])} has an AAAA record.",
                            "Use a DNS provider whose name servers answer over IPv6 (most large providers do)."))
    invalid = {ip: r for ip, r in routes.items() if r and r["status"] == "invalid"}
    unknown = {ip: r for ip, r in routes.items() if r and r["status"] in ("unknown", "not-found", "notfound")}
    for ip, r in invalid.items():
        out.append(_finding("medium", cat, f"Route to {ip} is RPKI-invalid",
                            f"{r['prefix']} is announced by {r['asn']}, which the published ROAs don't allow, so "
                            "networks that filter invalid routes can't reach the site.",
                            f"Ask the network operator ({r['asn']}) to fix the ROA or the announcement."))
    if unknown:
        nets = sorted({f"{r['prefix']} ({r['asn']})" for r in unknown.values()})
        out.append(_finding("low", cat, "Hosting network has no RPKI route record (ROA)",
                            f"{', '.join(nets)}: without a ROA, anyone can announce this address space and divert "
                            "traffic to the site (BGP hijack).",
                            "Ask the hosting provider or ISP that owns the addresses to publish ROAs (MANRS action 4)."))
    return out, rec
