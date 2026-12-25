"""Bulk import for the Heartbeat and Watchlist: rows pasted from Excel (tab-separated) or a CSV file.

Each row becomes a web check (http/https address), a server check (address + port, one per port) or a domain watch
(type 'domain'). Nothing is saved until the operator confirms the preview.
"""
import csv
import io
import ipaddress
import re

import heartbeat
import scanner
import servercheck

MAX_ROWS = 1000
HEADERS = {
    "name": ("name", "label", "description", "server name", "site name", "system", "service name", "title"),
    "address": ("address", "url", "host", "hostname", "host name", "ip", "ip address", "ipaddress", "domain",
                "fqdn", "server", "website", "site", "web address", "target", "dns name", "public ip", "private ip"),
    "port": ("port", "ports", "port number", "port(s)"),
    "group": ("group", "category", "location", "environment", "env", "section", "site group", "department", "zone"),
    "type": ("type", "service", "kind", "protocol", "check", "services"),
    "every": ("every", "interval", "frequency", "every minutes", "check every"),
}
WEB_TYPES = {"web", "website", "http", "https", "url", "site", "webpage", "web site", "page"}
DOMAIN_TYPES = {"domain", "watch", "certificate", "cert", "ssl", "tls certificate", "domain watch"}
SERVER_TYPES = {"server", "tcp", "host", "port", "service", "vm", "machine", "appliance"}
WEB_PORTS = {80: "http", 8000: "http", 8080: "http", 443: "https", 8443: "https"}


def _norm(h):
    return re.sub(r"[\s_]+", " ", str(h or "").strip().lower())


def _header_map(row):
    m = {}
    for i, cell in enumerate(row):
        c = _norm(cell)
        for key, words in HEADERS.items():
            if c in words and key not in m:
                m[key] = i
                break
    return m if "address" in m else None


def _ports(cell):
    out = []
    for p in re.findall(r"\d{1,5}", str(cell or "")):
        p = int(p)
        if 0 < p < 65536 and p not in out:
            out.append(p)
    return out[:20]


def _is_ip(h):
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def _looks_like_address(c):
    c = c.strip()
    if not c or " " in c:
        return False
    if re.match(r"(?i)^(https?|tcp)://", c):
        return True
    host = re.sub(r":\d{1,5}/?$", "", c).strip("[]")
    return _is_ip(host) or bool(servercheck.HOST_RE.match(host) and "." in host and not host.replace(".", "").isdigit())


def _every(cell, default):
    m = re.search(r"\d+", str(cell or ""))
    if not m:
        return default
    n = int(m[0])
    if re.search(r"(?i)\bh(ou)?rs?\b", str(cell)):
        n *= 60
    return next((v for v in heartbeat.EVERY_MINUTES if v >= n), heartbeat.EVERY_MINUTES[-1])


def _rows(text):
    text = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    sample = "\n".join(text.split("\n")[:20])
    delim = "\t" if "\t" in sample else ";" if sample.count(";") > sample.count(",") else ","
    rows = [r for r in csv.reader(io.StringIO(text), delimiter=delim) if any(c.strip() for c in r)]
    return rows[:MAX_ROWS + 1]


def parse(text, defaults, existing_urls=(), existing_domains=()):
    """-> list of items for the preview. defaults: every_minutes, fail_after, group_name."""
    rows = _rows(text)
    if not rows:
        raise ValueError("Paste the rows from Excel, or choose a CSV file.")
    hmap = _header_map(rows[0])
    start = 1 if hmap else 0
    seen_urls, seen_domains = set(existing_urls), set(existing_domains)
    items = []
    for n, row in enumerate(rows[start:start + MAX_ROWS], start=start + 1):
        cells = [c.strip() for c in row]
        get = lambda k: cells[hmap[k]] if hmap and k in hmap and hmap[k] < len(cells) else ""
        if hmap:
            name, addr, ports, group, typ, every = get("name"), get("address"), _ports(get("port")), get("group"), \
                _norm(get("type")), get("every")
        else:   # no header row: the first address-like cell, a cell of port numbers, then text cells for name, group
            addr = next((c for c in cells if _looks_like_address(c)), "")
            rest = [c for c in cells if c and c != addr]
            pc = next((c for c in rest if re.fullmatch(r"\d{1,5}([\s,;/]+\d{1,5})*", c)), "")
            ports = _ports(pc)
            texts = [c for c in rest if c != pc]
            typ = next((_norm(c) for c in texts if _norm(c) in WEB_TYPES | DOMAIN_TYPES | SERVER_TYPES
                        | set(servercheck.SERVICE_PORTS)), "")
            texts = [c for c in texts if _norm(c) != typ]
            name, group, every = (texts[0] if texts else ""), (texts[1] if len(texts) > 1 else ""), ""
        if len(items) >= MAX_ROWS:
            items.append({"line": n, "status": "error", "kind": "", "name": "", "address": "", "url": "", "group_name": "",
                          "every_minutes": 0, "message": f"Stopped at {MAX_ROWS} items; import the rest separately."})
            break
        items += _resolve(n, name, addr, ports, typ, group or defaults.get("group_name", ""),
                          _every(every, defaults["every_minutes"]), seen_urls, seen_domains)
    if len(rows) - start > MAX_ROWS:
        items.append({"line": MAX_ROWS + start + 1, "status": "error", "kind": "", "name": "", "address": "",
                      "message": f"Only the first {MAX_ROWS} rows are read."})
    return items


def _item(line, kind, name, address, url, group, every, status="ready", message=""):
    return {"line": line, "kind": kind, "name": re.sub(r"[\x00-\x1f\x7f]", "", name).strip()[:80],
            "address": address, "url": url, "group_name": heartbeat.clean_group(group), "every_minutes": every,
            "status": status, "message": message}


def _resolve(line, name, addr, ports, typ, group, every, seen_urls, seen_domains):
    addr = addr.strip()
    if not addr:
        return [_item(line, "", name, "", "", group, every, "error", "No address found in this row.")]
    svc_port = servercheck.SERVICE_PORTS.get(typ)
    if not ports and svc_port:
        ports = [svc_port]
    m = re.fullmatch(r"(?i)(?:tcp://)?(\[[0-9a-f:.]+\]|[^\s:/\[\]]+):(\d{1,5})/?", addr)
    if m and not re.match(r"(?i)^https?://", addr):
        addr, ports = m[1].strip("[]"), [int(m[2])] + [p for p in ports if p != int(m[2])]

    if typ in DOMAIN_TYPES:
        try:
            dom = scanner.normalise_domain(re.sub(r"(?i)^https?://", "", addr).split("/")[0].split(":")[0])
        except Exception as e:
            return [_item(line, "domain", name, addr, "", group, every, "error", str(e))]
        status = "duplicate" if dom in seen_domains else "ready"
        seen_domains.add(dom)
        return [_item(line, "domain", name or dom, dom, dom, group, every, status,
                      "Already on the Watchlist." if status == "duplicate" else "")]

    targets = []   # (kind, url, label)
    if re.match(r"(?i)^https?://", addr) or (typ in WEB_TYPES and not ports):
        try:
            targets.append(("web", heartbeat.normalise_url(addr), ""))
        except ValueError as e:
            return [_item(line, "web", name, addr, "", group, every, "error", str(e))]
    elif ports:
        host = re.sub(r"(?i)^tcp://", "", addr).split("/")[0].strip("[]").lower()
        for p in ports:
            if typ in WEB_TYPES:
                web = "http" if typ == "http" else "https" if typ == "https" else WEB_PORTS.get(p, "https")
            else:
                web = WEB_PORTS.get(p) if typ == "" and not _is_ip(host) else None
            if web:
                h = f"[{host}]" if ":" in host else host
                url = f"{web}://{h}" + ("" if (web, p) in (("http", 80), ("https", 443)) else f":{p}") + "/"
                try:
                    targets.append(("web", heartbeat.normalise_url(url), f"{web.upper()}"))
                except ValueError as e:
                    return [_item(line, "web", name, addr, "", group, every, "error", str(e))]
            else:
                targets.append(("server", servercheck.target_url(host, p), servercheck.service_name(p)))
    elif _is_ip(addr.strip("[]")) or typ in SERVER_TYPES:
        return [_item(line, "server", name, addr, "", group, every, "error",
                      "No port given. Add the port of a service to check, e.g. 22 for SSH, 3389 for Remote Desktop, "
                      "443 for a web page.")]
    else:
        try:
            targets.append(("web", heartbeat.normalise_url(addr), ""))
        except ValueError as e:
            return [_item(line, "web", name, addr, "", group, every, "error", str(e))]

    out = []
    for kind, url, label in targets:
        display = url
        status, msg, ev = "ready", "", every
        if kind == "server":
            try:
                host, port = servercheck.parse_target(url)
            except ValueError as e:
                out.append(_item(line, kind, name, addr, "", group, every, "error", str(e)))
                continue
            display = f"{host}:{port}"
            reason = servercheck.blocking_reason(port)
            if reason:
                out.append(_item(line, kind, name, display, url, group, every, "skipped", "Not added. " + reason))
                continue
            if ev < servercheck.MIN_EVERY_MINUTES:
                ev, msg = servercheck.MIN_EVERY_MINUTES, f"Checked every {servercheck.MIN_EVERY_MINUTES} min (the most often for servers)."
        if url in seen_urls:
            status, msg = "duplicate", "Already monitored."
        seen_urls.add(url)
        nm = name or (display if kind == "server" else re.sub(r"(?i)^https?://|/$", "", url))
        if name and len(targets) > 1 and label:
            nm = f"{name} · {label}"
        out.append(_item(line, kind, nm, display, url, group, ev, status, msg))
    return out
