"""Discovery (CT logs, DNS) and TLS checks for Domain Search. No storage here."""
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import requests
import tlsprobe
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

MAX_HOSTS = 300                     # targets checked per search
MAX_EXTRA = 200                     # extra targets a user may add
WORKERS = 16                        # parallel checks
TLS_TIMEOUT = 6                     # seconds per connection
CT_TIMEOUT = 45                     # seconds per CT source
CT_MAX_BYTES = 25 * 1024 * 1024     # cap on a CT response body
HTTP_HEAD_MAX = 32 * 1024           # cap on response headers read for HSTS
CERTSPOTTER_PAGES = 10
CT_RETRIES = 1                      # crt.sh often fails once and answers on the next try
CT_RETRY_PAUSE = 3                  # seconds
MAX_NAMES = 500                     # names a user may ask to try in DNS
USER_AGENT = "domain-search/2.0 (local admin tool)"
EXTRA_CA_FILE = os.environ.get("EXTRA_CA_FILE", "")   # e.g. your organisation's root CA, to trust internal certificates

LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
DOMAIN_RE = re.compile(rf"^(?:{LABEL}\.)+[a-z]{{2,63}}$")
COMMON_PREFIXES = [
    "www", "mail", "webmail", "smtp", "imap", "pop", "mx", "autodiscover", "owa", "remote", "vpn", "sslvpn",
    "portal", "eservices", "apply", "app", "apps", "api", "dev", "test", "staging", "uat", "qa", "demo",
    "complaints", "support", "helpdesk", "servicedesk", "intranet", "extranet", "hr", "erp", "crm",
    "finance", "payroll", "elearning", "lms", "moodle", "jobs", "careers", "events", "media", "cdn",
    "static", "assets", "files", "docs", "wiki", "blog", "news", "ftp", "sftp", "git", "gitlab",
    "jira", "confluence", "monitor", "grafana", "status", "ns1", "ns2", "dns", "adfs", "sso", "login",
    "auth", "id", "cloud", "backup", "db", "sql", "web", "web1", "web2", "old", "new", "beta",
]


class SearchError(Exception):
    pass


# ---------------------------------------------------------------- inputs ---

def normalise_domain(raw: str) -> str:
    value = (raw or "").strip().lower().rstrip(".")
    value = re.sub(r"^(https?://)", "", value).split("/")[0]
    if value.startswith("*."):
        value = value[2:]
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        raise SearchError("That is not a valid domain name.")
    if len(value) > 253 or not DOMAIN_RE.match(value):
        raise SearchError("Enter a domain name such as example.com (no paths or ports).")
    return value


def in_scope(name: str, domain: str) -> bool:
    return (name == domain or name.endswith("." + domain)) and len(name) <= 253 and bool(
        DOMAIN_RE.match(name.removeprefix("*.")))


def parse_targets(lines):
    """Extra targets typed by the user: 'host', 'host:port', 'ipv4' or 'ipv4:port'. Returns [(host, port)]."""
    if isinstance(lines, str):
        lines = lines.splitlines()
    out, bad = [], []
    for raw in list(lines)[: MAX_EXTRA * 2]:
        item = str(raw).strip().lower()
        if not item or item.startswith("#"):
            continue
        item = re.sub(r"^https?://", "", item).split("/")[0]
        host, _, port = item.partition(":")
        port = port or "443"
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            bad.append(raw); continue
        ok = False
        try:
            ipaddress.IPv4Address(host); ok = True
        except ValueError:
            ok = len(host) <= 253 and bool(DOMAIN_RE.match(host))
        if not ok:
            bad.append(raw); continue
        t = (host, int(port))
        if t not in out:
            out.append(t)
    if len(out) > MAX_EXTRA:
        raise SearchError(f"Too many extra hosts ({len(out)}). The limit is {MAX_EXTRA}.")
    if bad:
        raise SearchError("These extra hosts aren't valid: " + ", ".join(str(b)[:60] for b in bad[:5]))
    return out


NAME_RE = re.compile(rf"^(?:{LABEL}\.)*{LABEL}$")


def parse_names(lines):
    """Names to try in DNS, typed by the user: a label ('mos'), several labels ('dev.api') or a full name.
    Returns a cleaned, de-duplicated list."""
    if isinstance(lines, str):
        lines = re.split(r"[\s,;]+", lines)
    out, bad = [], []
    for raw in list(lines)[: MAX_NAMES * 2]:
        item = str(raw).strip().lower().rstrip(".")
        if not item or item.startswith("#"):
            continue
        if len(item) > 200 or not NAME_RE.match(item):
            bad.append(raw); continue
        if item not in out:
            out.append(item)
    if len(out) > MAX_NAMES:
        raise SearchError(f"Too many names to try ({len(out)}). The limit is {MAX_NAMES}.")
    if bad:
        raise SearchError("These names aren't valid: " + ", ".join(str(b)[:60] for b in bad[:5]))
    return out


def target_key(host, port):
    return host if port == 443 else f"{host}:{port}"


# ------------------------------------------------------- CT log sources ---

def _get_json(url, params):
    with requests.get(url, params=params, timeout=CT_TIMEOUT, stream=True,
                      headers={"User-Agent": USER_AGENT}) as r:
        r.raise_for_status()
        body, deadline = bytearray(), time.monotonic() + CT_TIMEOUT
        # read1() returns as soon as any data arrives, so the deadline also stops slow-drip responses
        while chunk := r.raw.read1(65536, decode_content=True):
            body.extend(chunk)
            if len(body) > CT_MAX_BYTES:
                raise SearchError("response too large")
            if time.monotonic() > deadline:
                raise SearchError("source too slow")
        return json.loads(body), r.headers


def _get_json_retry(url, params):
    """crt.sh often answers with an error or times out once, then works: try again after a short pause."""
    for attempt in range(CT_RETRIES + 1):
        try:
            return _get_json(url, params)
        except SearchError as e:
            if "too large" in str(e) or attempt == CT_RETRIES:
                raise
        except Exception:
            if attempt == CT_RETRIES:
                raise
        time.sleep(CT_RETRY_PAUSE)


def _crtsh_names(domain, include_expired):
    params = {"q": f"%.{domain}", "output": "json"}
    if not include_expired:
        params["exclude"] = "expired"
    data, _ = _get_json_retry("https://crt.sh/", params)
    names = {}
    for row in data if isinstance(data, list) else []:
        not_after = str(row.get("not_after", ""))[:10]
        for n in str(row.get("name_value", "")).lower().split("\n"):
            n = n.strip().rstrip(".")
            if n and (n not in names or not_after > names[n]):
                names[n] = not_after
    return names


def from_crtsh(domain):
    """crt.sh: every name on currently valid logged certificates (expired ones excluded)."""
    return _crtsh_names(domain, include_expired=False)


def from_crtsh_history(domain):
    """crt.sh: names whose own certificates have all expired. Hosts that later moved to a wildcard
    certificate (e.g. *.example.org) only show up here. Each name is checked live, so names that no
    longer exist are shown as not resolving."""
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return {n: d for n, d in _crtsh_names(domain, include_expired=True).items() if d and d < today}


def from_certspotter(domain):
    """SSLMate CertSpotter: currently valid certificates (free tier, rate-limited)."""
    names, after = {}, None
    for _ in range(CERTSPOTTER_PAGES):
        params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
        if after:
            params["after"] = after
        data, _ = _get_json("https://api.certspotter.com/v1/issuances", params)
        if not isinstance(data, list) or not data:
            break
        for item in data:
            not_after = str(item.get("not_after", ""))[:10]
            for n in item.get("dns_names", []):
                n = str(n).lower().rstrip(".")
                if n not in names or not_after > names[n]:
                    names[n] = not_after
        after = data[-1].get("id")
        if len(data) < 100 or not after:
            break
    return names


def _resolving(hosts):
    """The hosts that resolve in DNS."""
    def probe(host):
        try:
            socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
            return host
        except OSError:
            return None

    with ThreadPoolExecutor(WORKERS) as pool:
        return {h: "" for h in pool.map(probe, hosts) if h}


def from_common_names(domain):
    """Try a short list of common host names through DNS (finds hosts that use a wildcard certificate)."""
    return _resolving([f"{p}.{domain}" for p in COMMON_PREFIXES])


def from_names(domain, names):
    """Try the user's own names through DNS: 'mos' becomes mos.<domain>; full names are used as given."""
    hosts = []
    for n in names:
        h = n if (n == domain or n.endswith("." + domain)) else f"{n}.{domain}"
        if h not in hosts:
            hosts.append(h)
    return _resolving(hosts)


SOURCES = {"crtsh": ("crt.sh", from_crtsh), "history": ("Old certificates (crt.sh)", from_crtsh_history),
           "certspotter": ("CertSpotter", from_certspotter), "common": ("Common names (DNS)", from_common_names)}
NAMES_LABEL = "Your names (DNS)"


# --------------------------------------------------------- TLS checking ---

def _cn(name):
    attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if attrs:
        return attrs[0].value
    org = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    return org[0].value if org else name.rfc4514_string()


def _verify_context():
    ctx = ssl.create_default_context()
    # Python 3.13 adds strict X.509 checks that browsers don't apply; drop them so "trusted" means what a browser says
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    if EXTRA_CA_FILE and os.path.isfile(EXTRA_CA_FILE):
        ctx.load_verify_locations(cafile=EXTRA_CA_FILE)
    return ctx


def _open_context(legacy=False):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if legacy:  # only used to read the certificate of a server that offers nothing newer than TLS 1.0/1.1
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    return ctx


def _connect(ip, port, ctx, sni):
    sock = socket.create_connection((ip, port), timeout=TLS_TIMEOUT)
    try:
        return ctx.wrap_socket(sock, server_hostname=sni)
    except Exception:
        sock.close()
        raise


def _hsts(tls, host):
    """Send one HEAD request on an open TLS connection and return the HSTS header (None if absent, False if not HTTP)."""
    try:
        tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < HTTP_HEAD_MAX:
            chunk = tls.recv(4096)
            if not chunk:
                break
            buf += chunk
        head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
        if not head.startswith("HTTP/"):
            return False
        for line in head.split("\r\n")[1:]:
            name, _, value = line.partition(":")
            if name.strip().lower() == "strict-transport-security":
                return value.strip()[:200]
        return None
    except (OSError, ssl.SSLError):
        return False


def _legacy(ip, port, sni, version):
    """True if the server accepts this old TLS version, False if it refuses, None if this client can't test it."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ctx.maximum_version = version
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return None
    try:
        with _connect(ip, port, ctx, sni):
            return True
    except ssl.SSLError as e:
        text = f"{e.reason} {e}".upper()
        if "NO_PROTOCOLS_AVAILABLE" in text or "NO PROTOCOLS AVAILABLE" in text:
            return None
        return False
    except OSError:
        return False


def _key_info(cert):
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC {key.curve.name}", key.curve.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size
    return type(key).__name__, 0


def _describe(cert):
    return {"subject": _cn(cert.subject), "issuer": _cn(cert.issuer),
            "not_after": cert.not_valid_after_utc.strftime("%Y-%m-%d"),
            "self_signed": cert.subject == cert.issuer}


LIFETIME_200_FROM = "2026-03-15"
CIPHER_FINDINGS = {   # NIST SP 800-52r2, Mozilla Server Side TLS (intermediate), RFC 7465 (RC4), Sweet32 (3DES)
    "null_export_anon": ("high", "Accepts NULL, export or anonymous cipher suites: traffic can be read or tampered with."),
    "rc4": ("medium", "Accepts RC4 cipher suites, which are broken and prohibited (RFC 7465)."),
    "3des": ("medium", "Accepts 3DES cipher suites (Sweet32 attack)."),
    "no_fs": ("low", "Accepts cipher suites without forward secrecy (static RSA key exchange)."),
    "cbc": ("info", "Accepts CBC-mode cipher suites; Mozilla's intermediate profile allows only AEAD (GCM, ChaCha20)."),
}

def grade(findings):
    sev = {f["severity"] for f in findings}
    return "F" if "high" in sev else "C" if "medium" in sev else "B" if "low" in sev else "A"


def check_host(host, port=443, health=True):
    target = target_key(host, port)
    result = {"target": target, "host": host, "port": port, "ip": None, "private_ip": False,
              "status": "", "trusted": None, "error": None}
    if host.startswith("*."):
        result.update(status="wildcard", error="Wildcard name in a certificate, not a single host.")
        return result
    is_ip = False
    try:
        ipaddress.ip_address(host); is_ip = True; ip = host
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        except OSError:
            result.update(status="no_dns", error="Does not resolve in public/your DNS.")
            return result
        ip = sorted({i[4][0] for i in infos}, key=lambda a: (":" in a, a))[0]
    result["ip"] = ip
    try:
        result["private_ip"] = ipaddress.ip_address(ip).is_private
    except ValueError:
        pass
    sni = None if is_ip else host

    # 1. Would a browser trust it? (hostname check included)
    verify_error, legacy_only = None, False
    try:
        with _connect(ip, port, _verify_context(), host):
            result["trusted"] = True
    except ssl.SSLCertVerificationError as e:
        result["trusted"] = False
        verify_error = e.verify_message or str(e.reason)
        result["error"] = f"Not trusted: {verify_error}"
    except socket.timeout:
        result.update(status="timeout", error=f"No answer on port {port}.")
        return result
    except ssl.SSLError as e:
        # A modern handshake failed: is it a server stuck on TLS 1.0/1.1?
        if any(_legacy(ip, port, sni, v) for v in (ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1)):
            legacy_only = True
            result["trusted"] = False
            result["error"] = "Only offers TLS 1.0/1.1, which browsers refuse."
        else:
            result.update(status="no_https", error=f"No TLS on port {port} ({e.reason or type(e).__name__}).")
            return result
    except OSError as e:
        result.update(status="no_https", error=f"No TLS on port {port} ({type(e).__name__}).")
        return result

    # 2. Read the presented chain, the session and HSTS on one connection
    try:
        with _connect(ip, port, _open_context(legacy_only), sni) as tls:
            chain_der = tls.get_unverified_chain() or [tls.getpeercert(binary_form=True)]
            proto, cipher = tls.version(), (tls.cipher() or ("",))[0]
            hsts = _hsts(tls, host) if health else None
    except (OSError, ssl.SSLError) as e:
        result.update(status="tls_error", error=(result["error"] or "") + f" Could not read certificate ({type(e).__name__}).")
        return result

    chain = [x509.load_der_x509_certificate(d) for d in chain_der[:10]]
    cert = chain[0]
    nb, na = cert.not_valid_before_utc, cert.not_valid_after_utc
    now = datetime.now(timezone.utc)
    try:
        sans = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    key_type, key_bits = _key_info(cert)
    sig = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "none"
    result.update({
        "status": "ok", "tls_version": proto, "cipher": cipher,
        "subject": _cn(cert.subject), "issuer": _cn(cert.issuer),
        "issuer_org": next((a.value for a in cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)), ""),
        "not_before": nb.strftime("%Y-%m-%d"), "not_after": na.strftime("%Y-%m-%d"),
        "validity_days": (na - nb).days, "days_left": (na - now).days, "expired": now > na,
        "sans": sans[:100], "san_count": len(sans),
        "key_type": key_type, "key_bits": key_bits, "signature": sig,
        "serial": format(cert.serial_number, "X"),
        "fingerprint": hashlib.sha256(chain_der[0]).hexdigest().upper(),
        "chain": [_describe(c) for c in chain],
        "hsts": hsts if hsts is not False else None, "http": hsts is not False,
    })

    # 3. Health
    findings = []
    add = lambda sev, text: findings.append({"severity": sev, "text": text})
    if legacy_only:
        add("high", "Only offers TLS 1.0/1.1. Browsers refuse to connect.")
    if result["expired"]:
        add("high", f"Expired {-result['days_left']} days ago.")
    if verify_error:
        if "mismatch" in verify_error.lower() or "doesn't match" in verify_error.lower():
            add("high", f"The certificate isn't valid for {host}.")
        elif "local issuer" in verify_error.lower():
            add("high", "The chain doesn't lead to a trusted root: the intermediate is missing, or a private CA issued it"
                        + ("" if EXTRA_CA_FILE else " (set EXTRA_CA_FILE to trust your internal root CA)") + ".")
        elif "self-signed" in verify_error.lower() or "self signed" in verify_error.lower():
            add("high", "Self-signed certificate.")
        elif not result["expired"]:
            add("high", f"Not trusted: {verify_error}.")
    if sig in ("sha1", "md5"):
        add("high", f"Signed with {sig.upper()}, which browsers reject.")
    if key_type == "RSA" and key_bits < 2048 or key_type.startswith("EC") and key_bits < 256 or key_type == "DSA":
        add("high", f"Weak key: {key_type} {key_bits}-bit.")
    if not result["expired"] and result["days_left"] <= 14:
        add("medium", f"Expires in {result['days_left']} days.")
    elif not result["expired"] and result["days_left"] <= 30:
        add("low", f"Expires in {result['days_left']} days.")
    if proto in ("TLSv1", "TLSv1.1", "SSLv3") and not legacy_only:
        add("medium", f"Negotiated {proto}; TLS 1.2 or newer is expected.")
    legacy = {}
    if health:
        for name, version in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
            legacy[name] = _legacy(ip, port, sni, version)
            if legacy[name] and not legacy_only:
                add("medium", f"{name} is still enabled.")
        if result["http"] and not hsts:
            add("low", "No HSTS header, so browsers may still try plain HTTP first.")
    if result["trusted"] and result["validity_days"] > 398:
        add("low", f"Valid for {result['validity_days']} days; browsers only accept public certificates up to 398.")
    elif result["trusted"]:
        # CA/Browser Forum ballot SC-081: maximum lifetime 200 days from 15 Mar 2026, 100 from 15 Mar 2027, 47 from 15 Mar 2029
        if result["not_before"] >= LIFETIME_200_FROM and result["validity_days"] > 200:
            add("low", f"Valid for {result['validity_days']} days, but certificates issued since 15 Mar 2026 may last "
                       "at most 200 days (CA/Browser Forum SC-081), so browsers may reject it.")
        elif result["validity_days"] > 100 and health:
            add("info", f"Valid for {result['validity_days']} days. Public certificate lifetimes drop to 100 days in "
                        "March 2027 and 47 days in March 2029, so renewal needs to be automated (ACME).")
    if health and proto == "TLSv1.2":
        add("low", "TLS 1.3 isn't offered; NIST SP 800-52r2 expects servers to support it.")
    if health and not legacy_only:
        with ThreadPoolExecutor(6) as pool:
            j_pq = pool.submit(tlsprobe.post_quantum, ip, port, sni)
            fams = dict(zip(tlsprobe.FAMILIES, pool.map(lambda c: tlsprobe.accepts(ip, port, sni, c),
                                                         tlsprobe.FAMILIES.values())))
            pq = j_pq.result()
        result["ciphers"], result["pq"] = fams, pq
        for fam, (sev, text) in CIPHER_FINDINGS.items():
            if fams.get(fam):
                add(sev, text)
        if pq in ("no", "no_tls13"):
            add("info", "No post-quantum key exchange (X25519MLKEM768). NIST IR 8547 deprecates RSA and elliptic-curve "
                        "key exchange after 2030, and traffic recorded today could be decrypted later.")
    result["legacy"] = legacy
    result["findings"] = findings
    result["grade"] = grade(findings) if health else None
    return result


# ------------------------------------------------------------- pipeline ---

def run_search(domain, chosen_sources, extra_targets, check_tls=True, health=True, try_names=()):
    """Discover names and check them. Returns the same structure the UI and the watchlist store."""
    names, source_report = {}, []
    jobs = [(SOURCES[k][0], SOURCES[k][1]) for k in chosen_sources]
    if try_names:
        jobs.append((NAMES_LABEL, lambda d: from_names(d, try_names)))
    for label, fn in jobs:
        try:
            found = {n: d for n, d in fn(domain).items() if in_scope(n, domain)}
            source_report.append({"source": label, "ok": True, "count": len(found)})
            for n, d in found.items():
                entry = names.setdefault((n, 443), {"ct_not_after": "", "sources": []})
                entry["sources"].append(label)
                entry["ct_not_after"] = max(entry["ct_not_after"], d)
        except Exception as e:  # one failing source must not stop the others
            source_report.append({"source": label, "ok": False, "count": 0,
                                  "error": f"{type(e).__name__}: {str(e)[:160]}"})
    names.setdefault((domain, 443), {"ct_not_after": "", "sources": ["Searched domain"]})
    for t in extra_targets:
        names.setdefault(t, {"ct_not_after": "", "sources": []})["sources"].append("Added by you")
    if extra_targets:
        source_report.append({"source": "Added by you", "ok": True, "count": len(extra_targets)})

    extra = set(extra_targets)   # your extra hosts are always checked; the 300 cap applies to discovered names
    found = sorted((t for t in names if t not in extra), key=lambda t: (t[0].startswith("*."), t[0].count("."), t[0], t[1]))
    truncated = len(found) > MAX_HOSTS
    targets = found[:MAX_HOSTS] + list(extra_targets)
    if check_tls:
        with ThreadPoolExecutor(WORKERS) as pool:
            results = list(pool.map(lambda t: check_host(t[0], t[1], health), targets))
    else:
        results = [{"target": target_key(*t), "host": t[0], "port": t[1], "status": "not_checked"} for t in targets]
    for r, t in zip(results, targets):
        r.update(names[t])
    return {"domain": domain, "sources": source_report, "truncated": truncated, "total_found": len(names),
            "results": results, "health": bool(health and check_tls),
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
