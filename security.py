"""SC - read-only security checks for hosts found by Domain Search, and email DNS checks for the searched domain.

Only ordinary public requests are made: page and file GETs, one XML-RPC "list methods" call on WordPress sites,
and DNS lookups. No logins, no passwords, no fuzzing, no load. Results are returned to the browser and never stored.
"""
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import dns.exception
import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.resolver
import requests
import urllib3

from scanner import USER_AGENT
import netcheck
import vulns

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)   # certificate trust is graded by the TLS check

TIMEOUT = (5, 8)            # connect, read (seconds)
HOST_BUDGET = 40            # seconds per host before the remaining checks are skipped
PAGE_MAX = 512 * 1024       # bytes read from the home page
FILE_MAX = 64 * 1024        # bytes read from any other path
MAX_REDIRECTS = 4
PATH_WORKERS = 6
AUTHOR_IDS = 5              # ?author=1..N
PLUGIN_README_MAX = 8
CORS_PROBE_ORIGIN = "https://sc-check.invalid"
DNS_SERVERS = [None, "8.8.8.8", "1.1.1.1"]   # None = this PC's own resolver; the public ones catch stale caches
DKIM_SELECTORS = ["selector1", "selector2", "selector1-azurecomm-prod-net", "selector2-azurecomm-prod-net",
                  "google", "default", "k1", "s1", "s2", "dkim", "mail"]

SEVERITIES = ("high", "medium", "low", "info")


def _finding(sev, cat, title, detail="", fix=""):
    return {"severity": sev, "category": cat, "title": title, "detail": detail, "fix": fix}


def _mask(slug):
    slug = str(slug)
    return slug[:3] + "***" if len(slug) > 3 else slug[:1] + "***"


# ----------------------------------------------------------- HTTP helpers ---

class _Fetcher:
    """GETs with a byte cap, no cookies kept, redirects followed only within the same host."""

    def __init__(self, host, deadline):
        self.host, self.deadline = host.lower(), deadline
        self.s = requests.Session()
        self.s.headers["User-Agent"] = USER_AGENT
        self.s.trust_env = False   # never send these requests through a system proxy with stored credentials

    def expired(self):
        return time.monotonic() > self.deadline

    def get(self, url, cap=FILE_MAX, follow=False, headers=None, method="GET", data=None):
        """Returns (response, body bytes, final url) or (None, b"", url) on any failure."""
        hops = 0
        while True:
            if self.expired():
                return None, b"", url
            try:
                r = self.s.request(method, url, timeout=TIMEOUT, allow_redirects=False, stream=True, verify=False,
                                   headers=headers or {}, data=data)
            except requests.RequestException:
                return None, b"", url
            body = bytearray()
            try:
                for chunk in r.iter_content(16384):
                    body.extend(chunk)
                    if len(body) >= cap:
                        break
            except (requests.RequestException, OSError):
                pass
            finally:
                r.close()
            self.s.cookies.clear()
            loc = r.headers.get("Location")
            if follow and loc and r.status_code in (301, 302, 303, 307, 308) and hops < MAX_REDIRECTS:
                nxt = urljoin(url, loc)
                parts = urlsplit(nxt)
                # same host only (http->https upgrades allowed): never chase a redirect to another or an internal host
                if parts.scheme in ("http", "https") and (parts.hostname or "").lower() == self.host:
                    url, hops, method, data = nxt, hops + 1, "GET", None
                    continue
            return r, bytes(body[:cap]), url


def _is_html(r, body):
    ctype = (r.headers.get("Content-Type") or "").lower()
    head = body[:512].lstrip().lower()
    return "html" in ctype or head.startswith(b"<!doctype") or head.startswith(b"<html")


def _text(body):
    return body.decode("utf-8", "replace")


# ------------------------------------------------------------ the checks ---

def _headers(r, https):
    out = []
    h = {k.lower(): v for k, v in r.headers.items()}
    cat = "Security headers"
    if https:
        hsts = h.get("strict-transport-security")
        if not hsts:
            out.append(_finding("low", cat, "No HSTS header",
                                "Browsers may still try plain HTTP first, where traffic can be intercepted.",
                                "Send Strict-Transport-Security: max-age=31536000; includeSubDomains"))
        else:
            m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            if not m or int(m.group(1)) < 15552000:
                out.append(_finding("low", cat, "HSTS max-age is short", f"Strict-Transport-Security: {hsts[:120]}",
                                    "Use max-age of at least 15552000 (180 days); 31536000 is typical."))
    csp, csp_ro = h.get("content-security-policy"), h.get("content-security-policy-report-only")
    if not csp:
        if csp_ro:
            out.append(_finding("low", cat, "CSP is in report-only mode",
                                "The policy is only reported, not enforced, so it doesn't block injected scripts.",
                                "When the console shows no violations, rename the header to Content-Security-Policy."))
        else:
            out.append(_finding("medium", cat, "No Content-Security-Policy",
                                "Nothing limits which scripts the page may load, so an injection flaw is easier to exploit.",
                                "Add a Content-Security-Policy; start in report-only mode, then enforce it."))
    else:
        script = re.search(r"script-src([^;]*)", csp, re.I) or re.search(r"default-src([^;]*)", csp, re.I)
        if script and ("'unsafe-inline'" in script.group(1) or "'unsafe-eval'" in script.group(1)):
            out.append(_finding("low", cat, "CSP allows unsafe-inline or unsafe-eval scripts",
                                "This weakens the protection CSP gives against injected scripts.",
                                "Move inline scripts to files, or use nonces/hashes, then drop 'unsafe-inline'/'unsafe-eval'."))
        out += _csp_grade(csp, script.group(1) if script else None)
    frame_ok = bool(h.get("x-frame-options")) or bool(csp and re.search(r"frame-ancestors", csp, re.I))
    if not frame_ok:
        out.append(_finding("medium", cat, "Page can be framed by other sites (clickjacking)",
                            "No X-Frame-Options and no CSP frame-ancestors.",
                            "Send X-Frame-Options: SAMEORIGIN, or CSP frame-ancestors 'self'."))
    if (h.get("x-content-type-options") or "").lower() != "nosniff":
        out.append(_finding("low", cat, "No X-Content-Type-Options: nosniff",
                            "Browsers may guess file types, which can turn an upload into a script.",
                            "Send X-Content-Type-Options: nosniff"))
    if not h.get("referrer-policy"):
        out.append(_finding("low", cat, "No Referrer-Policy",
                            "Full page addresses (and anything in them) leak to other sites in the Referer header.",
                            "Send Referrer-Policy: strict-origin-when-cross-origin"))
    if not h.get("permissions-policy"):
        out.append(_finding("info", cat, "No Permissions-Policy",
                            "Camera, microphone, location and similar features aren't explicitly switched off.",
                            "Send Permissions-Policy: camera=(), microphone=(), geolocation=()"))
    out += _modern_headers(h, https)
    return out


def _csp_grade(csp, script_src):
    """OWASP / CSP Level 3 grading of an enforced policy, beyond unsafe-inline."""
    out, cat = [], "Security headers"
    if script_src is None:
        out.append(_finding("low", cat, "CSP doesn't limit scripts",
                            "The policy has neither script-src nor default-src, so any script source is allowed.",
                            "Add default-src 'self' (or a script-src list) to the policy."))
    else:
        loose = [s for s in script_src.split() if s in ("*", "https:", "http:", "data:", "blob:")
                 or s.startswith("*") and s != "*"]
        if loose and "'strict-dynamic'" not in script_src:
            out.append(_finding("low", cat, "CSP script sources are too broad",
                                f"Script sources include {', '.join(loose[:4])}, which lets scripts load from almost "
                                "anywhere, so the policy barely limits an injected script.",
                                "List only the hosts the site really loads scripts from (or use nonces with "
                                "'strict-dynamic')."))
    obj = re.search(r"object-src([^;]*)", csp, re.I)
    default = re.search(r"default-src([^;]*)", csp, re.I)
    if not (obj and "'none'" in obj.group(1)) and not (not obj and default and "'none'" in default.group(1)):
        out.append(_finding("info", cat, "CSP doesn't block plugins (object-src)",
                            "Without object-src 'none', old plugin content can be used to run script.",
                            "Add object-src 'none' to the policy."))
    if not re.search(r"base-uri", csp, re.I):
        out.append(_finding("info", cat, "CSP has no base-uri",
                            "An injected <base> tag could make the page's relative script links load from another site.",
                            "Add base-uri 'self' (or 'none') to the policy."))
    return out


OBSOLETE_HEADERS = {
    "expect-ct": "Expect-CT is obsolete (Certificate Transparency is now enforced by browsers).",
    "public-key-pins": "Public-Key-Pins (HPKP) was removed from browsers and risks locking visitors out.",
    "feature-policy": "Feature-Policy was replaced by Permissions-Policy.",
}


def _modern_headers(h, https):
    """OWASP Secure Headers Project: obsolete headers and newer isolation headers."""
    out, cat = [], "Security headers"
    xss = (h.get("x-xss-protection") or "").strip()
    if xss and not xss.startswith("0"):
        out.append(_finding("low", cat, "X-XSS-Protection is switched on",
                            f"X-XSS-Protection: {xss[:60]}. Browsers dropped this filter, and where it still runs it "
                            "can be abused to leak data from the page (OWASP now says to turn it off).",
                            "Remove the header, or send X-XSS-Protection: 0, and rely on Content-Security-Policy."))
    for name, why in OBSOLETE_HEADERS.items():
        if h.get(name):
            out.append(_finding("info", cat, f"Obsolete header: {name.title()}", why, f"Remove the {name.title()} header."))
    if https:
        hsts = h.get("strict-transport-security") or ""
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        if m and int(m.group(1)) >= 15552000 and not (
                int(m.group(1)) >= 31536000 and re.search(r"includesubdomains", hsts, re.I)
                and re.search(r"preload", hsts, re.I)):
            out.append(_finding("info", cat, "HSTS isn't preload-ready",
                                f"Strict-Transport-Security: {hsts[:120]}. Preloading builds HTTPS-only into browsers, "
                                "so even the very first visit can't be downgraded.",
                                "When every subdomain serves HTTPS, send max-age=31536000; includeSubDomains; preload "
                                "and submit the domain at hstspreload.org."))
    if not h.get("cross-origin-opener-policy"):
        out.append(_finding("info", cat, "No Cross-Origin-Opener-Policy",
                            "Pages opened from other sites can keep a handle to this window (cross-window attacks, "
                            "XS-Leaks).",
                            "Send Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups if sign-in "
                            "pop-ups are used)."))
    return out


def _disclosure(r, body, html):
    out, cat = [], "Version disclosure"
    for name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator", "X-OWA-Version"):
        v = r.headers.get(name)
        if not v:
            continue
        if re.search(r"\d", v) or name != "Server":
            out.append(_finding("low", cat, f"{name} header reveals the software" + (" version" if re.search(r"\d", v) else ""),
                                f"{name}: {v[:100]}",
                                f"Remove the {name} header (or its version) in the web server or app configuration."))
    if html:
        for g in _generators(_text(body)):
            out.append(_finding("low", cat, "Generator tag reveals software", f'<meta name="generator" content="{g}">',
                                "Remove generator meta tags (for WordPress: remove_action('wp_head', 'wp_generator') plus plugin tags)."))
    return out


def _is_m365(host):
    """True for a Microsoft 365 mail host (*.outlook.com), matched on the name's ending, not a substring."""
    h = str(host or "").lower().rstrip(".")
    return h == "outlook.com" or h.endswith(".outlook.com")


def _generators(text):
    gens = re.findall(r"<meta[^>]{1,300}?name=[\"']generator[\"'][^>]{0,300}?content=[\"']([^\"']{1,80})", text, re.I)
    gens += re.findall(r"<meta[^>]{1,300}?content=[\"']([^\"']{1,80})[\"'][^>]{0,300}?name=[\"']generator[\"']", text, re.I)
    return sorted(set(gens))[:5]


# ------------------------------------------------ third-party scripts (PCI DSS 4.0 6.4.3 / 11.6.1) ---

SCRIPT_TAG = re.compile(r"<script\b[^>]*>", re.I)
STYLE_TAG = re.compile(r"<link\b[^>]*rel=[\"']?stylesheet[^>]*>", re.I)
ATTR = lambda name: re.compile(rf"\b{name}\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", re.I)
SRC, HREF, INTEGRITY = ATTR("src"), ATTR("href"), ATTR("integrity")
SECOND_LEVEL = {"co", "com", "org", "gov", "edu", "net", "ac", "mil", "or", "ne", "go", "gob", "nic"}


def site_of(host):
    """Registered domain, roughly: example.com, example.org.uk, bbc.co.uk."""
    parts = host.lower().rstrip(".").split(".")
    n = 3 if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL else 2
    return ".".join(parts[-n:])


def _attr(rx, tag):
    m = rx.search(tag)
    return next((g for g in m.groups() if g is not None), "") if m else ""


def third_party(html, page_url, host):
    """External scripts and stylesheets on the page: [{url, host, kind, sri}] (other sites only)."""
    own = site_of(host)
    out, seen = [], set()
    for kind, tag_rx, url_rx in (("script", SCRIPT_TAG, SRC), ("style", STYLE_TAG, HREF)):
        for tag in tag_rx.findall(html[:PAGE_MAX]):
            src = _attr(url_rx, tag).strip()
            if not src:
                continue
            url = urljoin(page_url, src)
            h = (urlsplit(url).hostname or "").lower()
            if not h or site_of(h) == own or url in seen:
                continue
            seen.add(url)
            out.append({"url": url[:300], "host": h, "kind": kind, "sri": bool(_attr(INTEGRITY, tag))})
    return out[:100]


def _script_findings(items):
    out, cat = [], "Third-party scripts"
    scripts = [i for i in items if i["kind"] == "script"]
    if not items:
        return out
    hosts = sorted({i["host"] for i in items})
    no_sri = [i for i in scripts if not i["sri"]]
    if no_sri:
        out.append(_finding("low", cat, f"{len(no_sri)} third-party script{'s' if len(no_sri) > 1 else ''} without integrity checks",
                            "Loaded without Subresource Integrity, so if that site is hacked the change runs on this page: "
                            + ", ".join(i["url"] for i in no_sri[:8]) + ("..." if len(no_sri) > 8 else ""),
                            "Add integrity=\"sha384-...\" crossorigin=\"anonymous\" to fixed-version scripts, or host "
                            "them on this site. Scripts that change by design (analytics, tag managers) can't use SRI: "
                            "keep them on an approved list and limit them with CSP."))
    out.append(_finding("info", cat, f"Home page loads code from {len(hosts)} other site{'s' if len(hosts) > 1 else ''}",
                        ", ".join(hosts[:15]) + (f" (+{len(hosts) - 15} more)" if len(hosts) > 15 else "")
                        + f". {len(scripts)} script(s), {len(items) - len(scripts)} stylesheet(s).",
                        "Keep an inventory of every script with the reason it's needed (PCI DSS 4.0 req. 6.4.3), and "
                        "use the Heartbeat's script watch to be alerted when they change (req. 11.6.1)."))
    return out


SESSIONISH = re.compile(r"sess|sid|auth|token|login|jwt|wordpress_|wp-settings|asp\.net|phpsessid|jsession|laravel|csrf", re.I)


def _set_cookies(r):
    return r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw.headers, "getlist") else []


def _cookies(r, https):
    raw = _set_cookies(r)
    no_secure, no_http, no_same = [], [], []
    for c in raw[:30]:
        name = c.split("=", 1)[0].strip()[:40]
        attrs = c.lower()
        if https and not re.search(r";\s*secure\s*(;|$)", attrs):
            no_secure.append(name)
        if "httponly" not in attrs and SESSIONISH.search(name):
            no_http.append(name)
        if "samesite" not in attrs:
            no_same.append(name)
    out, cat = [], "Cookies"
    no_secure, no_http, no_same = (list(dict.fromkeys(x)) for x in (no_secure, no_http, no_same))   # same name twice
    if no_secure:
        sev = "medium" if any(SESSIONISH.search(n) for n in no_secure) else "low"
        out.append(_finding(sev, cat, "Cookies without the Secure flag", ", ".join(no_secure),
                            "Mark cookies Secure so they're never sent over plain HTTP."))
    if no_http:
        out.append(_finding("medium", cat, "Session cookies readable by scripts (no HttpOnly)", ", ".join(no_http),
                            "Mark session and login cookies HttpOnly."))
    if no_same:
        out.append(_finding("low", cat, "Cookies without SameSite", ", ".join(no_same),
                            "Set SameSite=Lax (or Strict) to limit cross-site request forgery."))
    return out


def _cors(f, url):
    r, _, _ = f.get(url, cap=1024, headers={"Origin": CORS_PROBE_ORIGIN})
    if r is None:
        return []
    acao = r.headers.get("Access-Control-Allow-Origin", "")
    cred = r.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
    if acao == CORS_PROBE_ORIGIN and cred:
        return [_finding("high", "CORS", "Any website can read this site's responses as the signed-in user",
                         "The server echoes any Origin and allows credentials.",
                         "Only allow a fixed list of trusted origins; never reflect the Origin header with credentials.")]
    if acao == CORS_PROBE_ORIGIN:
        return [_finding("low", "CORS", "Any website may read this site's responses",
                         "The server echoes any Origin in Access-Control-Allow-Origin.",
                         "Only allow the origins that need access.")]
    return []


def _http_redirect(f, host):
    r, _, final = f.get(f"http://{host}/", cap=4096, follow=True)
    if r is None:
        return []
    if final.startswith("https://"):
        return []
    if r.status_code < 400:
        return [_finding("medium", "Transport", "Plain HTTP doesn't redirect to HTTPS",
                         f"http://{host}/ answers {r.status_code} without moving to HTTPS.",
                         "Redirect all HTTP requests to HTTPS with a 301, and send HSTS.")]
    return []


# path, test(response, body) -> finding or None
def _p_git(r, b):
    if r.status_code == 200 and b.lstrip().startswith(b"ref:"):
        return _finding("high", "Exposed files", "Git repository is public (/.git/)",
                        "/.git/HEAD can be read, so the whole source code and its history may be downloadable.",
                        "Block /.git/ in the web server (deny all) or remove it from the web root.")


def _p_env(r, b):
    if r.status_code == 200 and not _is_html(r, b) and re.search(rb"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", b):
        return _finding("high", "Exposed files", "Environment file is public (/.env)",
                        "/.env usually holds database passwords and API keys.",
                        "Remove it from the web root or deny access, then change every secret it contained.")


def _p_wpconfig(path):
    def t(r, b):
        if r.status_code == 200 and b"DB_PASSWORD" in b:
            return _finding("high", "Exposed files", f"WordPress config backup is public ({path})",
                            "It contains the database password.",
                            "Delete the file, then change the database password and the WordPress salts.")
    return t


def _p_debuglog(r, b):
    if r.status_code == 200 and not _is_html(r, b):
        if b.strip():
            return _finding("medium", "Exposed files", "WordPress debug log is public (/wp-content/debug.log)",
                            "PHP errors reveal file paths, plugin names and sometimes data.",
                            "Set WP_DEBUG_LOG to false (or a path outside the web root) and delete the file.")
        return _finding("low", "Exposed files", "WordPress debug log is public but empty (/wp-content/debug.log)",
                        "Anything logged later will be readable.", "Turn WP_DEBUG_LOG off and delete the file.")


def _p_sig(sig, sev, title, fix):
    needle = sig.lower().encode()
    def t(r, b):
        if r.status_code == 200 and needle in b.lower():
            return _finding(sev, "Exposed files", title, "", fix)
    return t


def _p_dsstore(r, b):
    if r.status_code == 200 and b[:8] == b"\x00\x00\x00\x01Bud1":
        return _finding("low", "Exposed files", "Mac folder index is public (/.DS_Store)",
                        "It lists file names in the folder.", "Delete .DS_Store files from the web root.")


def _p_svn(r, b):
    if r.status_code == 200 and b.startswith(b"SQLite format 3"):
        return _finding("high", "Exposed files", "Subversion folder is public (/.svn/)",
                        "/.svn/wc.db can be read, so file names and often the source code can be downloaded.",
                        "Block /.svn/ in the web server (deny all) or remove it from the web root.")


def _p_tomcat(r, b):
    auth = (r.headers.get("WWW-Authenticate") or "").lower()
    if (r.status_code == 401 and "tomcat" in auth) or (r.status_code == 200 and b"tomcat web application manager" in b.lower()):
        return _finding("medium", "Exposed files", "Tomcat Manager is reachable from the internet (/manager/html)",
                        "It asks for a password, so it can be attacked with password guessing; it deploys code when signed in.",
                        "Remove the manager app, or allow it only from admin IPs (RemoteAddrValve in manager.xml).")


def _p_laravel_log(r, b):
    if r.status_code == 200 and not _is_html(r, b) and re.search(rb"\.(?:ERROR|WARNING|INFO|DEBUG|CRITICAL):", b):
        return _finding("high", "Exposed files", "Laravel log is public (/storage/logs/laravel.log)",
                        "Application errors can include file paths, SQL, user data and keys.",
                        "Serve only the /public folder as the web root, block /storage, delete the log and change any secrets it shows.")


PATHS = [
    ("/.git/HEAD", _p_git),
    ("/.svn/wc.db", _p_svn),
    ("/manager/html", _p_tomcat),
    ("/.env", _p_env),
    ("/server-status", _p_sig("Apache Server Status", "medium", "Apache server-status page is public",
                              "Restrict /server-status to localhost or remove mod_status.")),
    ("/phpinfo.php", _p_sig("phpinfo()", "medium", "phpinfo page is public (/phpinfo.php)",
                            "Delete it: it shows the server's full configuration.")),
    ("/info.php", _p_sig("phpinfo()", "medium", "phpinfo page is public (/info.php)",
                         "Delete it: it shows the server's full configuration.")),
    ("/elmah.axd", _p_sig("Error Log for", "medium", "ASP.NET error log is public (/elmah.axd)",
                          "Restrict ELMAH to administrators (allowRemoteAccess=0).")),
    ("/trace.axd", _p_sig("Application Trace", "medium", "ASP.NET trace is public (/trace.axd)",
                          "Turn tracing off in web.config.")),
    ("/actuator/env", _p_sig("propertySources", "high", "Spring Boot /actuator/env is public",
                             "Restrict actuator endpoints; it can reveal secrets.")),
    ("/.DS_Store", _p_dsstore),
]
WP_PATHS = [
    ("/wp-content/debug.log", _p_debuglog),
    ("/wp-config.php.bak", _p_wpconfig("/wp-config.php.bak")),
    ("/wp-config.php~", _p_wpconfig("/wp-config.php~")),
    ("/wp-config.php.save", _p_wpconfig("/wp-config.php.save")),
    ("/wp-config.old", _p_wpconfig("/wp-config.old")),
    ("/readme.html", _p_sig("WordPress", "low", "WordPress readme.html is public",
                            "Delete readme.html (it returns after updates, so block it in the server or a snippet).")),
    ("/wp-content/uploads/", _p_sig("Index of /", "low", "Uploads folder lists its files",
                                    "Turn off directory listing (Options -Indexes) for /wp-content/uploads/.")),
]

# extra paths for one platform (keyed by the app name _platform returns)
APP_PATHS = {
    "Drupal": [("/CHANGELOG.txt", _p_sig("Drupal", "low", "Drupal CHANGELOG.txt reveals the version",
                                         "Delete CHANGELOG.txt and the other .txt files in the web root, or block them in the server.")),
               ("/core/CHANGELOG.txt", _p_sig("Drupal", "low", "Drupal core/CHANGELOG.txt reveals the version",
                                              "Block /core/*.txt in the web server."))],
    "Joomla": [("/administrator/manifests/files/joomla.xml", _p_sig("<version>", "low", "Joomla version file is public",
                                                                    "Block /administrator/manifests/ in the web server."))],
    "Laravel (PHP)": [("/storage/logs/laravel.log", _p_laravel_log)],
}

# ------------------------------------------------------------ platform ---
# Firewall / VPN / device portals, recognised by URL path, cookie names or page title (never by body text, which may
# simply mention a vendor).
APPLIANCES = [
    ("Fortinet FortiGate", lambda h, c, u, t: "/remote/login" in u or "svpncookie" in c or "fgt_lang" in c or "fortigate" in t),
    ("Cisco ASA / AnyConnect", lambda h, c, u, t: "/+cscoe+/" in u or "webvpn" in c or "webvpncontext" in c),
    ("Citrix NetScaler / Gateway", lambda h, c, u, t: "/vpn/index.html" in u or "/logon/logonpoint/" in u
                                                        or any(n.startswith("nsc_") for n in c) or "netscaler" in t),
    ("Palo Alto GlobalProtect", lambda h, c, u, t: "/global-protect/" in u or "globalprotect" in t),
    ("Ivanti / Pulse Connect Secure", lambda h, c, u, t: "/dana-na/" in u or "dssignin" in c),
    ("SonicWall", lambda h, c, u, t: "sonicwall" in t or "sonicwall" in h.get("server", "").lower()),
    ("Sophos Firewall", lambda h, c, u, t: "sophos" in t),
    ("MikroTik RouterOS", lambda h, c, u, t: "routeros" in t or "mikrotik" in t),
]
WEB_SERVERS = [("coyote", "Tomcat"), ("microsoft-iis", "IIS"), ("kestrel", "Kestrel"), ("openresty", "OpenResty"),
               ("nginx", "nginx"), ("litespeed", "LiteSpeed"), ("apache", "Apache"), ("caddy", "Caddy"),
               ("cloudflare", "Cloudflare"), ("jetty", "Jetty")]


def _platform(r, text, final, host):
    """What the host runs, from headers, cookie names and page markers. Returns {app, web, hosting, kind, wordpress}.
    kind decides where fixes are made: wordpress, cms, iis, java, node, php, dotnet, appliance, server or ""."""
    h = {k.lower(): v for k, v in r.headers.items()}
    server, powered = h.get("server", ""), h.get("x-powered-by", "").lower()
    cookies = {c.split("=", 1)[0].strip().lower() for c in _set_cookies(r)}
    url = final.lower()
    m = re.search(r"<title[^>]{0,200}>([^<]{0,200})", text, re.I)
    title = (m.group(1) if m else "").lower()
    gen = " ".join(re.findall(r"<meta[^>]{1,300}?name=[\"']generator[\"'][^>]{0,300}?content=[\"']([^\"']{1,80})", text, re.I))
    gen = (gen + " " + h.get("x-generator", "")).lower()
    same = rf"(?:(?:https?:)?//{re.escape(host)}(?::\d+)?)?"   # a link to this host (relative, or absolute to the same name)
    wordpress = bool(re.search(rf"(?:href|src)\s*=\s*[\"']{same}/wp-(?:content|includes)/", text, re.I)
                     or bool(re.search(r"https://api\.w\.org/", text + " " + h.get("link", ""))) or "wordpress" in gen)

    app, kind = "", ""
    for name, test in APPLIANCES:
        if test(h, cookies, url, title):
            app, kind = name, "appliance"
            break
    if not kind:
        if wordpress:
            app, kind = "WordPress", "wordpress"
        elif "drupal" in gen or "x-drupal-cache" in h or "x-drupal-dynamic-cache" in h:
            app, kind = "Drupal", "cms"
        elif "joomla" in gen:
            app, kind = "Joomla", "cms"
        elif "x-owa-version" in h or "/owa/" in url:
            app, kind = "Microsoft Exchange (OWA)", "iis"
        elif "laravel_session" in cookies:
            app, kind = "Laravel (PHP)", "php"
        elif "next.js" in powered or "__NEXT_DATA__" in text:
            app, kind = "Next.js (Node)", "node"
        elif "express" in powered:
            app, kind = "Express (Node)", "node"
        elif ("jsessionid" in cookies or "servlet" in powered or "jsp" in powered
              or re.search(r"tomcat|coyote|jetty|jboss|wildfly|glassfish|weblogic", server, re.I)):
            app, kind = "Java", "java"
        elif (re.search(r"\basp\.net\b", powered) or "x-aspnet-version" in h or "x-aspnetmvc-version" in h
              or cookies & {"asp.net_sessionid", ".aspxauth"} or any(n.startswith(".aspnetcore.") for n in cookies)):
            app, kind = "ASP.NET", "aspnet"
        elif "php" in powered or "phpsessid" in cookies:
            app, kind = "PHP", "php"
    web = next((name for key, name in WEB_SERVERS if key in server.lower()), "")
    if kind == "aspnet":
        kind = "dotnet" if web == "Kestrel" else "iis"
    if not kind and web == "IIS":
        kind = "iis"
    hosting = "Azure App Service" if any(n.startswith("arraffinity") for n in cookies) else ""
    return {"app": app, "web": web, "hosting": hosting, "kind": kind or ("server" if web else ""), "wordpress": kind == "wordpress"}


def _paths(f, base, items):
    def one(item):
        path, test = item
        r, b, _ = f.get(base + path)
        if r is None:
            return None
        try:
            return test(r, b)
        except Exception:   # a check must never break the scan
            return None
    with ThreadPoolExecutor(PATH_WORKERS) as pool:
        return [x for x in pool.map(one, items) if x]


def _wordpress(f, base, home_html, login_page=False):
    out, cat = [], "WordPress"
    # user names
    leaked = []
    for i in range(1, AUTHOR_IDS + 1):
        r, _, _ = f.get(f"{base}/?author={i}", cap=1024)
        loc = (r.headers.get("Location") or "") if r is not None else ""
        m = re.search(r"/author/([^/?#]+)", loc)
        if m:
            leaked.append(_mask(m.group(1)))
    if leaked:
        out.append(_finding("medium", cat, "User names leak through ?author=N",
                            f"{len(leaked)} of ?author=1..{AUTHOR_IDS} redirect to a user's page: {', '.join(leaked)}",
                            "Block ?author= requests early (template_redirect priority 1) and disable redirect_canonical for them."))
    r, b, _ = f.get(f"{base}/wp-json/wp/v2/users", cap=FILE_MAX)
    if r is not None and r.status_code == 200 and b'"slug"' in b:
        slugs = re.findall(rb'"slug"\s*:\s*"([^"]{1,60})"', b)[:10]
        out.append(_finding("medium", cat, "REST API lists user accounts (/wp-json/wp/v2/users)",
                            ", ".join(_mask(s.decode("utf-8", "replace")) for s in slugs),
                            "Require login for the users endpoint (rest_endpoints filter) or a security plugin rule."))
    r, b, _ = f.get(f"{base}/wp-sitemap-users-1.xml", cap=FILE_MAX)
    if r is not None and r.status_code == 200 and b"<loc>" in b:
        out.append(_finding("low", cat, "User sitemap is public (/wp-sitemap-users-1.xml)", "It lists author pages.",
                            "Remove the users sitemap: add_filter('wp_sitemaps_add_provider', ...) for 'users'."))
    # login page: only when asked for (off by default, so login-protection plugins never see ESC)
    if login_page:
        r, b, _ = f.get(f"{base}/wp-login.php", cap=FILE_MAX)
        if r is not None and r.status_code == 200 and b'name="log"' in b:
            out.append(_finding("info", cat, "Login page is open to everyone",
                                "wp-login.php shows the login form. SC can't test lockout or 2FA (that needs logins).",
                                "Confirm a lockout plugin and 2FA are on, or put a gate/IP allow-list in front of wp-login.php."))
    else:
        out.append(_finding("info", cat, "Login page not checked",
                            "ESC didn't open wp-login.php, so it can't say whether the login form is public.",
                            "To include it, tick \"Check the WordPress login page\" under Options and run ESC again "
                            "(one ordinary page view, no login attempt)."))
    # XML-RPC
    xml = b'<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params/></methodCall>'
    r, b, _ = f.get(f"{base}/xmlrpc.php", cap=FILE_MAX, method="POST", data=xml, headers={"Content-Type": "text/xml"})
    if r is not None and b"<methodResponse" in b:
        if b"system.multicall" in b:
            out.append(_finding("medium", cat, "XML-RPC is on, with system.multicall",
                                "Attackers can try hundreds of passwords in one request, past most lockout plugins.",
                                "Disable XML-RPC (add_filter('xmlrpc_enabled', '__return_false') and block /xmlrpc.php)."))
        else:
            out.append(_finding("low", cat, "XML-RPC answers", "xmlrpc.php is reachable.",
                                "Disable XML-RPC unless an app (e.g. Jetpack) needs it."))
    # plugin versions from readme.txt
    plugins = sorted(set(re.findall(r"wp-content/plugins/([a-z0-9_-]{2,60})/", home_html)))[:PLUGIN_README_MAX]
    shown = []
    def readme(pl):
        r, b, _ = f.get(f"{base}/wp-content/plugins/{pl}/readme.txt", cap=8192)
        if r is not None and r.status_code == 200:
            m = re.search(rb"Stable tag:\s*([0-9][0-9.]*)", b, re.I)
            if m:
                return f"{pl} {m.group(1).decode()}"
    with ThreadPoolExecutor(PATH_WORKERS) as pool:
        shown = [x for x in pool.map(readme, plugins) if x]
    if shown:
        out.append(_finding("low", cat, "Plugin versions are public (readme.txt)", ", ".join(shown),
                            "Block /wp-content/plugins/*/readme.txt in the web server so attackers can't match versions to known flaws."))
    return out


def _mixed_content(html):
    hits = re.findall(r"<(?:script|iframe|link|img)[^>]{1,500}?(?:src|href)=[\"'](http://[^\"']{1,500})", html, re.I)
    if hits:
        example = hits[0][:120]
        return [_finding("low", "Transport", "Page loads resources over plain HTTP (mixed content)",
                         f"{len(hits)} element(s), e.g. {example}",
                         "Change those links to https:// (or protocol-relative).")]
    return []


def check_host(host, port=443, https=True, login_page=False):
    """Run SC on one host. https=False means the host didn't answer TLS, so plain HTTP is checked instead.
    login_page=True also opens wp-login.php on WordPress sites (off by default)."""
    started = time.monotonic()
    f = _Fetcher(host, started + HOST_BUDGET)
    hostport = host if (https and port == 443) or (not https and port in (80, 443)) else f"{host}:{port}"
    scheme = "https" if https else "http"
    base = f"{scheme}://{hostport}"
    result = {"target": host if port == 443 else f"{host}:{port}", "url": base + "/", "https": https,
              "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "findings": [],
              "reachable": False, "status_code": None, "wordpress": False}

    r, body, final = f.get(base + "/", cap=PAGE_MAX, follow=True)
    if r is None:
        result["error"] = f"No answer on {base}/"
        return result
    result.update(reachable=True, status_code=r.status_code, final_url=final)
    html = _is_html(r, body)
    text = _text(body) if html else ""
    findings = []
    if not https:
        findings.append(_finding("high" if r.status_code < 400 else "medium", "Transport", "Served over plain HTTP only",
                                 f"{base}/ answers {r.status_code} and there is no HTTPS on port {port}.",
                                 "Install a certificate and serve the site over HTTPS, then redirect HTTP to it."))
    if r.status_code == 200 and not body.strip(b" \t\r\n\x00"):
        zeros = bool(body) and not body.strip(b"\x00")   # a body of only zero bytes: a server-side write/compression fault
        findings.append(_finding("high" if zeros else "medium", "Availability", "Home page is blank",
                                 f"{final} answers 200 with a body of {len(body):,} zero bytes, so visitors see a blank "
                                 "page. This usually means the server is writing empty files (full disk, PHP-FPM or "
                                 "nginx temporary storage, or a broken page cache)." if zeros else
                                 f"{final} answers 200 with an empty body, so visitors without a session see a blank page.",
                                 "If the site uses a page cache, delete the cache and check again in a private window; "
                                 "otherwise check the server's PHP error log."))
    findings += _headers(r, final.startswith("https://"))
    findings += _disclosure(r, body, html)
    findings += _cookies(r, final.startswith("https://"))
    if html:
        if re.search(r"<title>\s*Index of /", text, re.I):
            findings.append(_finding("medium", "Exposed files", "Directory listing is on for the home page",
                                     "Visitors can browse the files in the web root.", "Turn off directory listing (Options -Indexes)."))
        if final.startswith("https://"):
            findings += _mixed_content(text)
    if https and port == 443:
        findings += _http_redirect(f, host)
    findings += _cors(f, base + "/")
    plat = _platform(r, text, final, host)
    wordpress = plat["wordpress"]
    result["wordpress"], result["platform"] = wordpress, plat
    findings += _paths(f, base, PATHS + (WP_PATHS if wordpress else []) + APP_PATHS.get(plat["app"], []))
    if wordpress:
        findings += _wordpress(f, base, text, login_page)
    r2, b2, _ = f.get(base + "/.well-known/security.txt", cap=4096)
    if not (r2 is not None and r2.status_code == 200 and b"contact:" in b2.lower()):
        findings.append(_finding("info", "Disclosure policy", "No security.txt",
                                 "There's no published way for researchers to report a problem.",
                                 "Publish /.well-known/security.txt with a Contact: line (RFC 9116)."))
    if html:
        scripts = third_party(text, final, host)
        result["scripts"] = scripts
        findings += _script_findings(scripts)
    gens = _generators(text) if html else []
    plugins = next((x["detail"].split(", ") for x in findings if x["title"] == "Plugin versions are public (readme.txt)"), [])
    comps = vulns.components({k.lower(): v for k, v in r.headers.items()}, gens, plugins)
    vfind, result["vulns"] = vulns.check(comps)
    findings += vfind
    if f.expired():
        findings.append(_finding("info", "Scan", "Some checks were skipped", "The host was too slow to finish in time.", ""))
    order = {s: i for i, s in enumerate(SEVERITIES)}
    findings.sort(key=lambda x: (order.get(x["severity"], 9), x["category"], x["title"]))
    result["findings"] = findings
    result["seconds"] = round(time.monotonic() - started, 1)
    return result


# --------------------------------------------------------- email DNS ---

DNS_LIFETIME = 3            # seconds per lookup per resolver
DNS_WORKERS = 8
DKIM_KEY = re.compile(r"(?:^|;)\s*p=([A-Za-z0-9+/=]{20,})")   # a real key; an empty "p=" means "no DKIM"


def _ask(server, name, rtype):
    """One resolver, one lookup. Returns (answers, answered): answered is False when the resolver failed."""
    try:
        res = dns.resolver.Resolver(configure=server is None)
        if server:
            res.nameservers = [server]
        res.lifetime = DNS_LIFETIME
        return [b"".join(rr.strings).decode("utf-8", "replace") if rtype == "TXT" else rr.to_text()
                for rr in res.resolve(name, rtype)], True
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return [], True
    except (dns.exception.DNSException, OSError, ValueError):
        return [], False


def _query(name, rtype, per_server=False, auth=()):
    """With auth (IP addresses of the domain's current name servers): ask those directly, so the answer is the live
    zone even when some of the domain's name servers hold an old copy. Otherwise, or if they don't answer, ask this
    PC's resolver and two public ones at the same time and merge the answers (a record counts as published if any
    resolver sees it). Retries once if nothing answered. With per_server=True also returns each server's answers."""
    replies = []
    for servers in ([list(auth)] if auth else []) + [DNS_SERVERS, DNS_SERVERS]:
        with ThreadPoolExecutor(len(servers)) as pool:
            replies = list(pool.map(lambda s: _ask(s, name, rtype), servers))
        if any(ok for _, ok in replies):
            break
    each = [a for a, ok in replies if ok]
    answers = []
    for a in each:
        for x in a:
            if x not in answers:
                answers.append(x)
    any_ok = bool(each)
    return (answers, any_ok, each) if per_server else (answers, any_ok)


def _has_key(txts):
    return any(DKIM_KEY.search(t.replace(" ", "")) for t in txts)


def _selector(domain, sel, auth=()):
    """Returns (selector, state, detail): state is ok, broken, nokey, revoked or None (not published)."""
    name = f"{sel}._domainkey.{domain}"
    cnames, _ = _query(name, "CNAME", auth=auth)
    if cnames:
        targets = [c.rstrip(".") for c in cnames]
        if any(_has_key(_query(t, "TXT", auth=auth if t.lower().endswith("." + domain) else ())[0]) for t in targets):
            return sel, "ok", None
        broken = [t for t in targets if t.lower().endswith("." + domain)]
        return (sel, "broken", broken[0]) if broken else (sel, "nokey", targets[0])
    txts, _ = _query(name, "TXT", auth=auth)
    if _has_key(txts):
        return sel, "ok", None
    if any(re.search(r"(?:^|;)\s*p=\s*(;|$)", t) for t in txts):
        return sel, "revoked", None
    return sel, None, None


def _provider(ns):
    """A readable DNS provider name for a name server host."""
    n = ns.lower()
    for key, label in (("azure-dns.", "Azure DNS"), ("cloudflare.", "Cloudflare"), ("awsdns", "AWS Route 53"),
                       ("googledomains.", "Google"), ("domaincontrol.", "GoDaddy")):
        if key in n:
            return label
    return n.split(".", 1)[1] if "." in n else n


def _ns_sync(domain):
    """Find the domain's name servers, ask each one directly for its SOA serial, and group them by provider.
    Servers of one provider with different serials are out of sync. Returns (findings, serials, groups) where
    groups maps provider -> {"servers", "ips" (current servers only), "serials"}."""
    ns, _ = _query(domain, "NS")
    servers = sorted({n.rstrip(".").lower() for n in ns})[:8]

    def serial(server):
        ips, _ = _query(server, "A")
        for ip in ips[:2]:
            try:
                reply = dns.query.udp(dns.message.make_query(domain, "SOA"), ip, timeout=DNS_LIFETIME)
                for rrset in reply.answer:
                    for rr in rrset:
                        if hasattr(rr, "serial"):
                            return server, rr.serial, ip
            except (dns.exception.DNSException, OSError, ValueError):
                continue
        return server, None, None

    with ThreadPoolExecutor(DNS_WORKERS) as pool:
        found = list(pool.map(serial, servers))
    serials = {s: v for s, v, _ in found}
    groups = {}
    for s, v, ip in found:
        g = groups.setdefault(_provider(s), {"servers": [], "ips": [], "serials": {}})
        g["servers"].append(s)
        g["serials"][s] = v
    out = []
    for prov, g in groups.items():
        vals = {v for v in g["serials"].values() if v is not None}
        newest = max(vals) if vals else None
        g["ips"] = [ip for s, v, ip in found if _provider(s) == prov and v is not None and v == newest][:3]
        if len(vals) > 1:   # same provider, different serials: a secondary isn't receiving updates
            stale = sorted(s for s, v in g["serials"].items() if v is not None and v != newest)
            out.append(_finding("medium", "DNS", f"{prov} name servers are out of sync",
                                f"Serials: " + ", ".join(f"{s} {v}" for s, v in sorted(g["serials"].items()) if v is not None)
                                + f". {', '.join(stale)} still serve older records.",
                                "Fix zone transfer to the stale server(s), then confirm every server shows the same serial."))
    silent = sorted(s for s, v in serials.items() if v is None)
    if silent and any(v is not None for v in serials.values()):
        out.append(_finding("low", "DNS", "A name server doesn't answer", ", ".join(silent),
                            "Fix or remove name servers that don't answer: lookups that reach them are slow or fail."))
    return out, serials, {p: g for p, g in groups.items() if g["ips"]}


def _email_checks(domain, auth=()):
    """SPF, DMARC, DKIM and CAA, read from the given name servers (or from resolvers when auth is empty)."""
    out, cat = [], "Email DNS"
    with ThreadPoolExecutor(DNS_WORKERS) as pool:
        j_txt = pool.submit(_query, domain, "TXT", True, auth)
        j_mx = pool.submit(_query, domain, "MX", False, auth)
        j_dmarc = pool.submit(_query, "_dmarc." + domain, "TXT", False, auth)
        j_caa = pool.submit(_query, domain, "CAA", False, auth)
        j_sel = [pool.submit(_selector, domain, s, auth) for s in DKIM_SELECTORS]
        txt, ok, txt_each = j_txt.result()
        mx, dmarc_txt, caa = j_mx.result()[0], j_dmarc.result()[0], j_caa.result()[0]
        selectors = [j.result() for j in j_sel]
    if not ok:
        return {"ok": False, "findings": [], "records": {}}
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    dmarc = [t for t in dmarc_txt if t.lower().startswith("v=dmarc1")]
    null_mx = len(mx) == 1 and mx[0].split()[-1] == "."        # RFC 7505: this domain takes no mail
    mx = [] if null_mx else mx
    found = [sel for sel, state, _ in selectors if state == "ok"]
    records = {"spf": spf, "dmarc": dmarc, "mx": mx, "caa": caa, "dkim_selectors": found}

    if not spf:
        out.append(_finding("medium", cat, "No SPF record",
                            "Anyone can send mail that claims to be from this domain.",
                            'Publish a TXT record, e.g. "v=spf1 include:spf.protection.outlook.com -all"'
                            + ("" if mx else ' (or "v=spf1 -all" if the domain sends no mail)') + "."))
    elif any(sum(1 for x in one if x.lower().startswith("v=spf1")) > 1 for one in txt_each):
        out.append(_finding("medium", cat, "More than one SPF record", " | ".join(spf)[:300],
                            "Merge them into one record: receivers treat two SPF records as an error."))
    else:
        s = spf[0].lower()
        if "+all" in s:
            out.append(_finding("high", cat, "SPF allows every server (+all)", spf[0][:200], "End the record with -all or ~all."))
        elif "?all" in s or not re.search(r"[~-]all", s):
            out.append(_finding("low", cat, "SPF doesn't reject other senders", spf[0][:200], "End the record with -all (or ~all while testing)."))
    if not dmarc:
        out.append(_finding("medium", cat, "No DMARC record",
                            "Receivers aren't told what to do with mail that fails SPF/DKIM, so spoofing works.",
                            f'Publish _dmarc.{domain} TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}"'))
    else:
        d = " ".join(dmarc).lower()
        if re.search(r"(?:^|;)\s*p\s*=\s*none", d):
            out.append(_finding("low", cat, "DMARC is in monitor mode (p=none)", dmarc[0][:200],
                                "After checking the reports, move to p=quarantine, then p=reject."))
        if "rua=" not in d:
            out.append(_finding("low", cat, "DMARC has no report address (rua=)", dmarc[0][:200],
                                f"Add rua=mailto:<mailbox>@{domain} so aggregate reports arrive."))
    for sel, state, detail in selectors:
        if state == "broken":
            out.append(_finding("medium", cat, f"DKIM selector {sel} points to a broken name", detail,
                                "The CNAME target was probably saved without a trailing dot, so the domain was added "
                                "to the end. Re-enter it with a trailing dot."))
        elif state == "nokey":
            out.append(_finding("low", cat, f"DKIM selector {sel} has no key yet", detail,
                                "The CNAME is published but its target has no key. Turn on signing with the mail provider."))
    m365 = any(_is_m365(m) for m in mx)
    if m365 and not {"selector1", "selector2"} & set(found):
        out.append(_finding("medium", cat, "Microsoft 365 mail without DKIM",
                            "MX points to Microsoft 365, but selector1/selector2._domainkey have no working key.",
                            "In Microsoft Defender > Email authentication > DKIM, publish both CNAMEs and enable signing."))
    elif m365 and not {"selector1", "selector2"} <= set(found):
        out.append(_finding("low", cat, "Only one Microsoft 365 DKIM selector works",
                            f"Working: {', '.join(sorted({'selector1', 'selector2'} & set(found)))}.",
                            "Publish both selector1 and selector2 CNAMEs so key rotation doesn't break signing."))
    if "selector1-azurecomm-prod-net" in found and "selector2-azurecomm-prod-net" not in found:
        out.append(_finding("medium", cat, "Azure email DKIM selector2 is missing",
                            "Only selector1-azurecomm-prod-net has a working key.", "Publish both Azure DKIM CNAMEs."))
    if mx and not found and not m365:
        out.append(_finding("low", cat, "No DKIM key found on common selectors",
                            f"Checked: {', '.join(DKIM_SELECTORS)}. Your mail provider may use another selector.",
                            "Turn on DKIM signing with your mail provider and publish its key."))
    if not caa:
        out.append(_finding("low", "Certificates", "No CAA record",
                            "Any certificate authority may issue certificates for this domain.",
                            f'Publish CAA records naming the CAs you use, e.g. {domain} CAA 0 issue "digicert.com"'))
    return {"ok": True, "findings": out, "records": records}


# ------------------------------------------------- email transport (MTA-STS, TLS-RPT, DANE) ---

STS_MAX = 64 * 1024


def _sts_policy(domain):
    """Fetch and parse https://mta-sts.<domain>/.well-known/mta-sts.txt (RFC 8461). Returns (policy dict, error)."""
    try:
        s = requests.Session()
        s.trust_env = False
        r = s.get(f"https://mta-sts.{domain}/.well-known/mta-sts.txt", timeout=TIMEOUT, allow_redirects=False,
                  stream=True, headers={"User-Agent": USER_AGENT})   # RFC 8461: the certificate must be valid
        body = r.raw.read(STS_MAX, decode_content=True)
        r.close()
    except requests.exceptions.SSLError:
        return None, "its HTTPS certificate isn't valid (senders must ignore a policy served with a bad certificate)"
    except requests.RequestException as e:
        return None, f"https://mta-sts.{domain}/ doesn't answer ({type(e).__name__})"
    if r.status_code != 200:
        return None, f"https://mta-sts.{domain}/.well-known/mta-sts.txt answers {r.status_code}"
    pol = {"mx": []}
    for line in body.decode("utf-8", "replace").splitlines():
        if ":" not in line:
            continue
        k, v = (x.strip() for x in line.split(":", 1))
        k = k.lower()
        if k == "mx":
            pol["mx"].append(v.lower().rstrip("."))
        elif k in ("version", "mode", "max_age"):
            pol[k] = v.lower()
    if pol.get("version") != "stsv1" or pol.get("mode") not in ("enforce", "testing", "none"):
        return None, "the policy file isn't a valid STSv1 policy (version/mode lines missing or wrong)"
    return pol, None


def _mx_matches(host, patterns):
    host = host.lower().rstrip(".")
    for p in patterns:
        if p.startswith("*."):
            if host.endswith(p[1:]) and host.count(".") == p.count("."):
                return True
        elif host == p:
            return True
    return False


def _mail_transport(domain, mx):
    """MTA-STS (RFC 8461), TLS-RPT (RFC 8460) and DANE for inbound mail (RFC 7672). Only when the domain takes mail."""
    out, cat = [], "Email transport"
    if not mx:
        return out, {}
    mx_hosts = [m.split()[-1].rstrip(".").lower() for m in mx][:5]
    with ThreadPoolExecutor(DNS_WORKERS) as pool:
        j_sts = pool.submit(_query, "_mta-sts." + domain, "TXT")
        j_rpt = pool.submit(_query, "_smtp._tls." + domain, "TXT")
        j_tlsa = [pool.submit(_query, f"_25._tcp.{h}", "TLSA") for h in mx_hosts[:3]]
        sts = [x for x in j_sts.result()[0] if x.lower().startswith("v=stsv1")]
        rpt = [x for x in j_rpt.result()[0] if x.lower().startswith("v=tlsrptv1")]
        tlsa = [j.result()[0] for j in j_tlsa]
    rec = {"mta_sts": sts, "tls_rpt": rpt, "dane_mx": [h for h, a in zip(mx_hosts, tlsa) if a]}
    example_mx = ("*.mail.protection.outlook.com" if any(_is_m365(h) for h in mx_hosts) else mx_hosts[0])
    if not sts:
        out.append(_finding("low", cat, "No MTA-STS policy",
                            "Servers sending mail to this domain use encryption only if it's offered, so an attacker "
                            "in the path can strip it (a STARTTLS downgrade) and read the mail.",
                            f'Publish _mta-sts.{domain} TXT "v=STSv1; id=20261201" and serve '
                            f"https://mta-sts.{domain}/.well-known/mta-sts.txt with: version: STSv1 / mode: testing / "
                            f"mx: {example_mx} / max_age: 604800. Move to mode: enforce once TLS-RPT reports are clean."))
    else:
        pol, err = _sts_policy(domain)
        rec["mta_sts_policy"] = pol
        if err:
            out.append(_finding("medium", cat, "MTA-STS is announced but its policy can't be used",
                                f"_mta-sts.{domain} is published, but {err}. Sending servers then ignore MTA-STS.",
                                f"Serve the policy file over HTTPS with a valid public certificate for mta-sts.{domain}."))
        else:
            if pol["mode"] != "enforce":
                out.append(_finding("low", cat, f"MTA-STS is in {pol['mode']} mode",
                                    f"mode: {pol['mode']}, so senders still deliver when encryption fails.",
                                    "When TLS-RPT reports show no failures, change the policy to mode: enforce "
                                    "and update the id in the TXT record."))
            missing = [h for h in mx_hosts if not _mx_matches(h, pol["mx"])]
            if missing:
                out.append(_finding("medium", cat, "An MX host isn't covered by the MTA-STS policy",
                                    f"Not matched by the policy's mx lines ({', '.join(pol['mx']) or 'none'}): {', '.join(missing)}.",
                                    "Add an mx: line for each mail server (wildcards like *.mail.protection.outlook.com "
                                    "are allowed); in enforce mode, mail to an unlisted server is refused."))
            if not str(pol.get("max_age", "")).isdigit() or int(pol.get("max_age", 0)) < 86400:
                out.append(_finding("info", cat, "MTA-STS max_age is short",
                                    f"max_age: {pol.get('max_age', 'missing')}.", "Use at least 604800 (1 week); 31557600 once stable."))
    if not rpt:
        out.append(_finding("low", cat, "No TLS reporting (TLS-RPT)",
                            "You won't hear about mail that couldn't be delivered securely to this domain.",
                            f'Publish _smtp._tls.{domain} TXT "v=TLSRPTv1; rua=mailto:tlsrpt@{domain}"'))
    elif "rua=" not in " ".join(rpt).lower():
        out.append(_finding("low", cat, "TLS-RPT record has no report address", rpt[0][:200], "Add rua=mailto:<mailbox>."))
    if not rec["dane_mx"]:
        m365 = any(_is_m365(h) for h in mx_hosts)
        out.append(_finding("info", cat, "No DANE (TLSA) records for inbound mail",
                            f"Checked _25._tcp for {', '.join(mx_hosts[:3])}. DANE needs DNSSEC and lets senders verify "
                            "the mail server's certificate from DNS.",
                            "Microsoft 365 supports inbound DANE once the domain is DNSSEC-signed and its MX points to the "
                            "newer *.mx.microsoft endpoint; until then MTA-STS gives most of the protection." if m365 else
                            "After enabling DNSSEC, publish TLSA records for each MX host (usually 3 1 1 of the server key)."))
    return out, rec


# ------------------------------------------------------------------- DNSSEC ---

def _dnssec(domain):
    out, cat = [], "DNSSEC"
    parent = domain.split(".", 1)[1] if "." in domain else ""
    try:   # the zone above (e.g. co.uk), which may be more than one label up
        res = dns.resolver.Resolver(configure=False)   # public resolvers: some local ones drop large DNSSEC answers
        res.nameservers = ["8.8.8.8", "1.1.1.1"]
        res.lifetime = DNS_LIFETIME
        parent = dns.resolver.zone_for_name(parent, resolver=res).to_text().rstrip(".") if parent else ""
    except (dns.exception.DNSException, OSError, ValueError):
        pass
    with ThreadPoolExecutor(3) as pool:
        j_ds = pool.submit(_query, domain, "DS")
        j_key = pool.submit(_query, domain, "DNSKEY")
        j_parent = pool.submit(_ask_public, parent, "DNSKEY") if parent else None
        ds, ds_ok = j_ds.result()
        keys = j_key.result()[0]
        parent_signed = bool(j_parent.result()[0]) if j_parent else True
    validated, broken = None, False
    for server in ("8.8.8.8", "1.1.1.1"):   # validating resolvers: AD set = the chain of trust checks out
        try:
            q = dns.message.make_query(domain, "SOA", want_dnssec=True)
            q.flags |= dns.flags.AD
            reply = dns.query.udp(q, server, timeout=DNS_LIFETIME)
            if reply.rcode() == dns.rcode.SERVFAIL:
                broken = True
            validated = bool(reply.flags & dns.flags.AD)
            break
        except (dns.exception.DNSException, OSError, ValueError):
            continue
    rec = {"ds": ds[:4], "dnskey": len(keys), "validated": validated, "parent_signed": parent_signed}
    if ds and (broken or validated is False):
        out.append(_finding("high", cat, "DNSSEC is broken",
                            f"The parent zone has DS records for {domain}, but validating resolvers "
                            + ("fail to answer (SERVFAIL)" if broken else "don't validate the answers")
                            + ". Visitors whose resolver checks DNSSEC can't reach the domain.",
                            "Make the DS records at the registrar match the zone's current signing key (KSK), "
                            "or remove the DS records until signing is fixed."))
    elif ds:
        pass   # signed and validating: nothing to report
    elif keys:
        out.append(_finding("low", cat, "Zone is signed, but DNSSEC isn't switched on at the registrar",
                            f"{domain} publishes DNSKEY records, but the parent zone has no DS record, so nobody "
                            "validates the signatures.",
                            "Copy the DS record from the DNS provider to the domain registrar."))
    elif not parent_signed:
        out.append(_finding("info", cat, "DNSSEC isn't available yet for this domain",
                            f"The parent zone {parent} isn't DNSSEC-signed, so {domain} can't join a chain of trust.",
                            f"Ask the {parent} registry when DNSSEC will be supported; sign the zone when it is."))
    elif ds_ok:
        out.append(_finding("low", cat, "DNSSEC isn't enabled",
                            "DNS answers for this domain aren't signed, so a resolver can be fed forged records "
                            "(cache poisoning) that send visitors or mail elsewhere.",
                            "Turn on DNSSEC signing at the DNS provider (Azure DNS, Cloudflare and most others support it), "
                            "then add the DS record at the domain registrar."))
    return out, rec


# --------------------------------------------------------- subdomain takeover ---

# Services where a CNAME can point at a name that someone else could later claim
TAKEOVER_SERVICES = (
    ("azurewebsites.net", "Azure App Service"), ("cloudapp.net", "Azure Cloud Services"),
    ("cloudapp.azure.com", "Azure VM public IP"), ("trafficmanager.net", "Azure Traffic Manager"),
    ("blob.core.windows.net", "Azure Blob Storage"), ("azureedge.net", "Azure CDN"), ("azurefd.net", "Azure Front Door"),
    ("azure-api.net", "Azure API Management"), ("azurecontainer.io", "Azure Container Instances"),
    ("azurestaticapps.net", "Azure Static Web Apps"), ("search.windows.net", "Azure Search"),
    ("s3.amazonaws.com", "AWS S3"), ("amazonaws.com", "AWS"), ("cloudfront.net", "AWS CloudFront"),
    ("elasticbeanstalk.com", "AWS Elastic Beanstalk"), ("github.io", "GitHub Pages"), ("herokuapp.com", "Heroku"),
    ("herokudns.com", "Heroku"), ("netlify.app", "Netlify"), ("vercel.app", "Vercel"), ("pages.dev", "Cloudflare Pages"),
    ("firebaseapp.com", "Firebase"), ("web.app", "Firebase"), ("ghost.io", "Ghost"), ("myshopify.com", "Shopify"),
    ("zendesk.com", "Zendesk"), ("freshdesk.com", "Freshdesk"), ("surge.sh", "Surge"), ("bitbucket.io", "Bitbucket"),
    ("fastly.net", "Fastly"), ("wpengine.com", "WP Engine"), ("pantheonsite.io", "Pantheon"),
    ("unbouncepages.com", "Unbounce"), ("readme.io", "ReadMe"), ("helpscoutdocs.com", "Help Scout"),
)
TAKEOVER_FINGERPRINTS = (
    (re.compile(r"404 Web Site not found", re.I), "Azure App Service"),
    (re.compile(r"There isn't a GitHub Pages site here", re.I), "GitHub Pages"),
    (re.compile(r"NoSuchBucket|The specified bucket does not exist", re.I), "AWS S3"),
    (re.compile(r"No such app|herokucdn\.com/error-pages/no-such-app", re.I), "Heroku"),
    (re.compile(r"Fastly error: unknown domain", re.I), "Fastly"),
    (re.compile(r"Repository not found", re.I), "Bitbucket"),
    (re.compile(r"project not found", re.I), "Surge"),
    (re.compile(r"Sorry, this shop is currently unavailable", re.I), "Shopify"),
    (re.compile(r"Help Center Closed", re.I), "Zendesk"),
    (re.compile(r"The thing you were looking for is no longer here", re.I), "Ghost"),
    (re.compile(r"Not Found - Request ID:", re.I), "Netlify"),
)
TAKEOVER_MAX_HOSTS = 500


def _ask_public(name, rtype):
    for server in ("8.8.8.8", "1.1.1.1"):
        ans, ok = _ask(server, name, rtype)
        if ok:
            return ans, True
    return [], False


def _ask_first(name, rtype):
    """This PC's resolver, then a public one. Returns (answers, answered)."""
    for server in (None, "8.8.8.8"):
        ans, ok = _ask(server, name, rtype)
        if ok:
            return ans, True
    return [], False


def _takeover(host, domain):
    chain, name = [], host
    for _ in range(6):
        c, _ = _ask_first(name, "CNAME")
        if not c:
            break
        name = c[0].rstrip(".").lower()
        chain.append(name)
    if not chain:
        return None
    target = chain[-1]
    service = next((label for suf, label in TAKEOVER_SERVICES if target == suf or target.endswith("." + suf)), None)
    a, a_ok = _ask_first(target, "A")
    aaaa, aaaa_ok = _ask_first(target, "AAAA")
    path = " → ".join([host] + chain)
    if not a and not aaaa and a_ok and aaaa_ok:   # the CNAME's target doesn't exist
        if service:
            return _finding("high", "Subdomain takeover", f"Possible subdomain takeover: {host}",
                            f"{path}, but that {service} name no longer exists. Anyone who creates a resource with that "
                            f"name on {service} would control {host} (and could serve pages or phishing under {domain}).",
                            f"Delete the CNAME for {host} if it's no longer used, or recreate the {service} resource "
                            "with that name straight away.")
        if not target.endswith("." + domain):
            return _finding("medium", "Subdomain takeover", f"Dangling CNAME: {host}",
                            f"{path}, which doesn't resolve. If that external name can be registered by someone else, "
                            f"they would control {host}.", f"Delete the CNAME for {host} or point it at a live name.")
        return None
    if service:   # the target exists: does the service say it isn't claimed?
        f = _Fetcher(host, time.monotonic() + 15)
        for scheme in ("https", "http"):
            r, body, _ = f.get(f"{scheme}://{host}/")
            if r is None:
                continue
            text = _text(body)
            for rx, label in TAKEOVER_FINGERPRINTS:
                if rx.search(text):
                    return _finding("high", "Subdomain takeover", f"Possible subdomain takeover: {host}",
                                    f"{path}. The {label} page says no site is set up for this name, so someone else "
                                    f"could claim it on {label} and serve content as {host}.",
                                    f"Delete the CNAME for {host}, or bind the name to your own {label} resource.")
            break
    return None


def _takeovers(domain, hosts):
    hosts = sorted({h.lower().rstrip(".") for h in hosts
                    if isinstance(h, str) and (h.lower().rstrip(".") == domain or h.lower().rstrip(".").endswith("." + domain))
                    and not h.startswith("*.")})[:TAKEOVER_MAX_HOSTS]
    if not hosts:
        return [], 0
    with ThreadPoolExecutor(16) as pool:
        found = [f for f in pool.map(lambda h: _takeover(h, domain), hosts) if f]
    return found, len(hosts)


def check_domain(domain, hosts=()):
    """Email DNS and CAA for the searched domain. When the domain's name servers belong to more than one provider,
    each provider's copy of the zone is checked on its own and any differences are reported. Also email transport
    security (MTA-STS, TLS-RPT, DANE), DNSSEC, and subdomain takeover for the hosts the search found."""
    started = time.monotonic()
    extra = ThreadPoolExecutor(5)
    j_dnssec = extra.submit(_dnssec, domain)
    j_reg = extra.submit(netcheck.registration, domain)
    j_net = extra.submit(netcheck.network, domain)
    j_take = extra.submit(_takeovers, domain, list(hosts) + [domain])
    ns_findings, serials, groups = _ns_sync(domain)
    copies = {}
    if len(groups) > 1:
        with ThreadPoolExecutor(len(groups)) as pool:
            jobs = {p: pool.submit(_email_checks, domain, g["ips"]) for p, g in groups.items()}
            copies = {p: j.result() for p, j in jobs.items()}
        copies = {p: c for p, c in copies.items() if c["ok"]}
    if len(copies) > 1:
        titles = {p: {f["title"] for f in c["findings"]} for p, c in copies.items()}
        common = set.intersection(*titles.values())
        first = next(iter(copies.values()))
        out = [f for f in first["findings"] if f["title"] in common]
        if any(t != common for t in titles.values()):
            parts = []
            for p, c in sorted(copies.items()):
                only = [f["title"] for f in c["findings"] if f["title"] not in common]
                parts.append(f"{p} ({', '.join(groups[p]['servers'])}): " + ("; ".join(only) if only else "none of these problems"))
            out.append(_finding(
                "medium", "DNS", "Your DNS providers hold different copies of the zone",
                f"The domain is delegated to {' and '.join(sorted(copies))}, and they give different answers, so mail "
                f"receivers and visitors see different records depending on which server they reach. "
                f"Problems in only one copy: " + " | ".join(parts),
                "Choose one provider as the source of truth and fix its records. Then, at the domain registrar, list "
                "only that provider's name servers, or copy the same zone to both and keep them identical."))
        records = {"copies": {p: c["records"] for p, c in copies.items()}}
    else:
        auth = next(iter(groups.values()))["ips"] if len(groups) == 1 else ()
        res = _email_checks(domain, auth)
        if not res["ok"]:
            extra.shutdown(wait=False, cancel_futures=True)
            return {"domain": domain, "findings": [_finding("info", "Email DNS", "DNS lookups failed",
                                                            "No resolver answered, so email DNS wasn't checked.", "")],
                    "records": {}, "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
        out, records = res["findings"], res["records"]
    out += ns_findings
    records["name_servers"] = serials
    mx = records.get("mx")
    if mx is None and records.get("copies"):
        mx = next(iter(records["copies"].values())).get("mx", [])
    transport, rec_t = _mail_transport(domain, mx or [])
    dnssec, rec_d = j_dnssec.result()
    takeover, n_hosts = j_take.result()
    reg = j_reg.result()
    net, rec_n = j_net.result()
    extra.shutdown()
    out += transport + dnssec + takeover + netcheck.registration_findings(domain, reg) + net
    records.update(transport=rec_t, dnssec=rec_d, takeover_hosts_checked=n_hosts, registration=reg, network=rec_n)
    order = {s: i for i, s in enumerate(SEVERITIES)}
    out.sort(key=lambda x: (order.get(x["severity"], 9), x["category"], x["title"]))
    return {"domain": domain, "findings": out, "records": records, "seconds": round(time.monotonic() - started, 1),
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")}
