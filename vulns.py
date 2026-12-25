"""Known vulnerabilities for the software versions a host reveals (OWASP Top 10 A06, CISA BOD 22-01).

Each (product, version) is looked up in the NIST NVD (CVE API 2.0, virtualMatchString = that exact version) and every
CVE found is checked against the CISA Known Exploited Vulnerabilities (KEV) catalog. Only product names and version
numbers leave this PC. Answers are cached in /data for a day; NVD's public rate limit (5 requests per 30 s, or 50
with NVD_API_KEY in .env) is respected, and lookups that don't finish within the check's time budget keep running in
the background so the next check has them.
"""
import hashlib
import json
import os
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout

import requests

from scanner import USER_AGENT

DATA_DIR = os.environ.get("DATA_DIR", "/data")
CACHE_DIR = os.path.join(DATA_DIR, "vulncache")
KEV_FILE = os.path.join(DATA_DIR, "kev.json")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_KEY = os.environ.get("NVD_API_KEY", "").strip()
CACHE_HOURS = 24
GAP = 0.7 if NVD_KEY else 6.5          # seconds between NVD requests
BUDGET = 20                            # seconds a host check waits for lookups
MAX_COMPONENTS = 12
SHOW_CVES = 5

# what a host reveals -> NVD CPE vendor:product ("*" vendor = match the product name from any vendor)
PRODUCTS = {
    "nginx": "*:nginx", "apache": "apache:http_server", "iis": "microsoft:internet_information_services",
    "openresty": "openresty:openresty", "litespeed": "litespeedtech:litespeed_web_server", "php": "php:php",
    "wordpress": "wordpress:wordpress", "drupal": "drupal:drupal", "joomla": "joomla:joomla\\!",
    "tomcat": "apache:tomcat", "jquery": "jquery:jquery",
}
LABELS = {"nginx": "nginx", "apache": "Apache httpd", "iis": "IIS", "openresty": "OpenResty", "litespeed": "LiteSpeed",
          "php": "PHP", "wordpress": "WordPress", "drupal": "Drupal", "joomla": "Joomla", "tomcat": "Tomcat"}
HEADER_RX = [
    ("nginx", re.compile(r"nginx/(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("openresty", re.compile(r"openresty/(\d+(?:\.\d+){1,3})", re.I)),
    ("apache", re.compile(r"Apache/(\d+\.\d+\.\d+)", re.I)),
    ("iis", re.compile(r"Microsoft-IIS/(\d+\.\d+)", re.I)),
    ("litespeed", re.compile(r"LiteSpeed/(\d+(?:\.\d+){1,3})", re.I)),
    ("php", re.compile(r"PHP/(\d+\.\d+\.\d+)", re.I)),
    ("tomcat", re.compile(r"Tomcat/(\d+\.\d+\.\d+)", re.I)),
]
GENERATOR_RX = [
    ("wordpress", re.compile(r"WordPress (\d+\.\d+(?:\.\d+)?)", re.I)),
    ("drupal", re.compile(r"Drupal (\d+(?:\.\d+){0,2})", re.I)),
    ("joomla", re.compile(r"Joomla!? (\d+\.\d+(?:\.\d+)?)", re.I)),
]

_nvd_lock = threading.Lock()
_last_call = [0.0]
_kev = {"at": 0.0, "ids": {}}
_kev_lock = threading.Lock()
_pool = ThreadPoolExecutor(2)


def _session():
    s = requests.Session()
    s.trust_env = False
    s.headers["User-Agent"] = USER_AGENT
    if NVD_KEY:
        s.headers["apiKey"] = NVD_KEY
    return s


def kev():
    """{CVE id: KEV entry} - refreshed once a day, the last good copy is kept on disk."""
    with _kev_lock:
        if time.time() - _kev["at"] < CACHE_HOURS * 3600 and _kev["ids"]:
            return _kev["ids"]
        data = None
        try:
            if time.time() - os.path.getmtime(KEV_FILE) < CACHE_HOURS * 3600:
                with open(KEV_FILE, encoding="utf-8") as fh:
                    data = json.load(fh)
        except (OSError, ValueError):
            pass
        if data is None:
            try:
                r = _session().get(KEV_URL, timeout=30)
                r.raise_for_status()
                data = r.json()
                tmp = KEV_FILE + ".tmp"
                with open(tmp, "w", encoding="utf-8") as fh:
                    json.dump(data, fh)
                os.replace(tmp, KEV_FILE)
            except (requests.RequestException, ValueError, OSError):
                try:
                    with open(KEV_FILE, encoding="utf-8") as fh:
                        data = json.load(fh)
                except (OSError, ValueError):
                    data = {"vulnerabilities": []}
        _kev["ids"] = {v["cveID"]: {"name": v.get("vulnerabilityName", ""), "ransomware": v.get("knownRansomwareCampaignUse") == "Known"}
                       for v in data.get("vulnerabilities", []) if v.get("cveID")}
        _kev["at"] = time.time()
        return _kev["ids"]


def _cache_path(cpe):
    return os.path.join(CACHE_DIR, hashlib.sha256(cpe.encode()).hexdigest()[:32] + ".json")


def _cached(cpe):
    try:
        p = _cache_path(cpe)
        if time.time() - os.path.getmtime(p) < CACHE_HOURS * 3600:
            with open(p, encoding="utf-8") as fh:
                return json.load(fh)
    except (OSError, ValueError):
        pass
    return None


def _score(cve):
    best = 0.0
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in cve.get("metrics", {}).get(key, []):
            best = max(best, float(m.get("cvssData", {}).get("baseScore", 0) or 0))
        if best:
            break
    return best


def _nvd(cpe):
    """[{id, score}] for every CVE that NVD says affects exactly this CPE (one product version)."""
    hit = _cached(cpe)
    if hit is not None:
        return hit
    with _nvd_lock:
        hit = _cached(cpe)
        if hit is not None:
            return hit
        wait = _last_call[0] + GAP - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        out, start = [], 0
        try:
            s = _session()
            while True:
                r = s.get(NVD_URL, params={"virtualMatchString": cpe, "resultsPerPage": 500, "startIndex": start},
                          timeout=30)
                _last_call[0] = time.monotonic()
                r.raise_for_status()
                d = r.json()
                out += [{"id": v["cve"]["id"], "score": _score(v["cve"])} for v in d.get("vulnerabilities", [])
                        if v.get("cve", {}).get("vulnStatus") != "Rejected"]
                start += d.get("resultsPerPage", 0)
                if start >= d.get("totalResults", 0) or not d.get("resultsPerPage") or start >= 2000:
                    break
                time.sleep(GAP)
        except (requests.RequestException, ValueError, KeyError):
            _last_call[0] = time.monotonic()
            return None
        try:
            os.makedirs(CACHE_DIR, exist_ok=True)
            tmp = _cache_path(cpe) + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(out, fh)
            os.replace(tmp, _cache_path(cpe))
        except OSError:
            pass
        return out


def components(headers, generators, plugins):
    """Software and versions a host reveals: [(key, label, version)]. plugins: ["slug 1.2.3", ...]."""
    found = {}
    for name in ("server", "x-powered-by"):
        v = headers.get(name, "")
        for key, rx in HEADER_RX:
            m = rx.search(v)
            if m:
                found[key] = (key, LABELS[key], m.group(1))
    for g in generators:
        for key, rx in GENERATOR_RX:
            m = rx.search(g)
            if m:
                found[key] = (key, LABELS[key], m.group(1))
    out = list(found.values())
    for p in plugins:
        slug, _, ver = p.partition(" ")
        if re.fullmatch(r"[a-z0-9_-]{2,60}", slug) and re.fullmatch(r"\d+(?:\.\d+){0,3}", ver):
            out.append(("plugin:" + slug, f"WordPress plugin {slug}", ver))
    return out[:MAX_COMPONENTS]


def _cpe(key, version):
    product = PRODUCTS.get(key) or "*:" + key.split(":", 1)[1].replace("-", "_")
    return f"cpe:2.3:a:{product}:{version}"


def check(comps):
    """Look up each component. Returns (findings, report) - report lists what was looked up and what wasn't yet."""
    from security import _finding   # late import: security imports this module
    if not comps:
        return [], {"components": [], "pending": []}
    known = kev()
    deadline = time.monotonic() + BUDGET
    jobs = [(c, _pool.submit(_nvd, _cpe(c[0], c[2]))) for c in comps]
    out, report, pending = [], [], []
    for (key, label, ver), job in jobs:
        try:
            cves = job.result(timeout=max(0.1, deadline - time.monotonic()))
        except FutureTimeout:
            pending.append(f"{label} {ver}")
            continue
        if cves is None:
            pending.append(f"{label} {ver}")
            continue
        report.append({"component": f"{label} {ver}", "cves": len(cves)})
        if not cves:
            continue
        exploited = [c for c in cves if c["id"] in known]
        worst = max(c["score"] for c in cves)
        top = sorted(cves, key=lambda c: (c["id"] not in known, -c["score"]))[:SHOW_CVES]
        listed = ", ".join(f"{c['id']}{' (KEV)' if c['id'] in known else ''}{f' {c['score']:.1f}' if c['score'] else ''}"
                           for c in top)
        backport = " Linux distributions sometimes patch without changing the version number, so confirm on the server." \
            if key in ("php", "apache", "nginx") else ""
        if exploited:
            names = "; ".join(known[c["id"]]["name"] for c in exploited[:3] if known[c["id"]]["name"])
            out.append(_finding("high", "Known vulnerabilities", f"{label} {ver} has actively exploited vulnerabilities",
                                f"{len(exploited)} of its {len(cves)} known CVEs are in CISA's Known Exploited "
                                f"Vulnerabilities catalog ({names}). {listed}.{backport}",
                                f"Update {label} to the latest version now; CISA requires KEV items to be fixed first."))
        else:
            sev = "medium" if worst >= 7 else "low"
            out.append(_finding(sev, "Known vulnerabilities", f"{label} {ver} has {len(cves)} known CVE{'s' if len(cves) > 1 else ''}",
                                f"Highest CVSS score {worst:.1f}. {listed}.{backport}",
                                f"Update {label} to the latest version."))
    if pending:
        out.append(_finding("info", "Known vulnerabilities", "Some versions weren't looked up yet",
                            f"Still waiting for the NVD (public rate limit): {', '.join(pending)}. The lookups carry on "
                            "in the background.",
                            "Run the check again in a minute. An NVD_API_KEY in .env makes lookups about 10 times faster."))
    return out, {"components": report, "pending": pending}
