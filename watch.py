"""Watchlist runs: re-check a saved domain, compare with the last run, send expiry alerts, and the scheduler loop."""
import fcntl
import logging
import os
import re
import threading
import time

import alerts
import netcheck
import scanner
import store

log = logging.getLogger("domain-search")
EVERY_HOURS = (6, 12, 24, 168)
THRESHOLDS = (90, 60, 30, 14, 7, 3, 1)
SCHEDULER_TICK = 30   # seconds


def summarise(payload):
    res = payload["results"]
    live = [r for r in res if r.get("status") == "ok"]
    valid = [r for r in live if not r.get("expired")]
    broken = [r for r in live if r.get("expired") or r.get("trusted") is False]
    soon = [r for r in valid if r.get("days_left", 1e9) <= 30 and r.get("trusted") is not False]
    nxt = min(valid, key=lambda r: r["days_left"], default=None)
    grades = {}
    for r in live:
        if r.get("grade"):
            grades[r["grade"]] = grades.get(r["grade"], 0) + 1
    reg = payload.get("registration") or {}
    return {"domain_expires": {"date": reg.get("expires"), "days": reg.get("days_left")} if reg.get("expires") else None,
            "total": payload["total_found"], "live": len(live), "broken": len(broken), "expiring30": len(soon),
            "grades": grades,
            "next": {"target": nxt["target"], "days": nxt["days_left"], "date": nxt["not_after"]} if nxt else None}


def compare(prev, cur):
    """What changed since the previous run of the same watch."""
    if not prev:
        return {"first_run": True}
    p = {r["target"]: r for r in prev["results"]}
    c = {r["target"]: r for r in cur["results"]}
    ch = {"new": sorted(set(c) - set(p)), "gone": sorted(set(p) - set(c)), "renewed": [], "grade": [], "status": []}
    for t in sorted(set(c) & set(p)):
        a, b = p[t], c[t]
        if a.get("fingerprint") and b.get("fingerprint") and a["fingerprint"] != b["fingerprint"]:
            ch["renewed"].append({"target": t, "from": a.get("not_after"), "to": b.get("not_after")})
        if a.get("grade") and b.get("grade") and a["grade"] != b["grade"]:
            ch["grade"].append({"target": t, "from": a["grade"], "to": b["grade"]})
        if a.get("status") != b.get("status"):
            ch["status"].append({"target": t, "from": a.get("status"), "to": b.get("status")})
    return {k: v for k, v in ch.items() if v}


def due_alerts(watch, payload):
    """Certificates that crossed an alert threshold (or expired) and haven't been alerted for that certificate yet."""
    items = []
    for r in payload["results"]:
        if r.get("status") != "ok" or not r.get("fingerprint"):
            continue
        days = r["days_left"]
        crossed = 0 if r.get("expired") else min((t for t in watch["thresholds"] if days <= t), default=None)
        if crossed is None:
            continue
        if not store.alert_already_sent(watch["id"], r["target"], r["fingerprint"], crossed):
            items.append((r, crossed))
    return items


_UNSAFE = re.compile(r"[\x00-\x1f\x7f\[\]()<>*_`~#|\\!]")


def plain(text, limit=120):
    """Text from remote certificates goes into emails and Teams cards: strip Markdown, link and control characters."""
    return _UNSAFE.sub("", str(text or "")).replace("://", " ").strip()[:limit] or "?"


def alert_lines(watch, items, changes):
    lines = []
    for r, crossed in sorted(items, key=lambda x: x[0]["days_left"]):
        when = f"expired {-r['days_left']} days ago" if r.get("expired") else f"expires in {r['days_left']} days ({r['not_after']})"
        lines.append(f"{r['target']}: {when}. Issuer {plain(r.get('issuer'))}.")
    if changes.get("new"):
        lines.append(f"New hosts found: {', '.join(changes['new'][:15])}" + (" ..." if len(changes["new"]) > 15 else ""))
    for g in changes.get("grade", []):
        if g["to"] == "F":
            lines.append(f"{g['target']}: TLS grade dropped from {g['from']} to F.")
    return lines


def due_domain_alert(watch, reg):
    """(target, fingerprint, threshold) when the domain registration crossed an alert point not yet alerted."""
    days = reg.get("days_left")
    if days is None:
        return None
    crossed = 0 if days < 0 else min((t for t in watch["thresholds"] if days <= t), default=None)
    if crossed is None:
        return None
    key = ("domain:" + watch["domain"], "reg:" + str(reg.get("expires")), crossed)
    return None if store.alert_already_sent(watch["id"], *key) else key


def registration_lines(watch, reg, item, prev, changes):
    lines = []
    if item:
        d = reg["days_left"]
        lines.append(f"Domain {watch['domain']}: registration " + (f"expired {-d} days ago" if d < 0 else
                     f"expires in {d} days ({reg['expires']})") + f". Registrar {plain(reg.get('registrar'))}.")
    old = (prev or {}).get("registration") or {}
    if old.get("found") and reg.get("found") and not changes.get("first_run"):
        for key, label in (("registrar", "Registrar"), ("registrant_org", "Registrant organisation")):
            if old.get(key) and reg.get(key) and old[key] != reg[key]:
                lines.append(f"Domain {watch['domain']}: {label} changed from {plain(old[key])} to {plain(reg[key])}.")
                changes.setdefault("registration", []).append({"field": key, "from": old[key], "to": reg[key]})
        if old.get("expires") and reg.get("expires") and old["expires"] != reg["expires"]:
            changes.setdefault("registration", []).append({"field": "expires", "from": old["expires"], "to": reg["expires"]})
    return lines


def run_watch(watch):
    payload = scanner.run_search(watch["domain"], watch["sources"], [tuple(t) for t in watch["extra"]],
                                 check_tls=True, health=watch["health"], try_names=watch.get("names") or [])
    payload["registration"] = netcheck.registration(watch["domain"])
    prev = store.previous_payload(watch["id"])
    changes = compare(prev, payload)
    items = due_alerts(watch, payload)
    lines = alert_lines(watch, items, changes if not changes.get("first_run") else {})
    reg_item = due_domain_alert(watch, payload["registration"])
    lines = registration_lines(watch, payload["registration"], reg_item, prev, changes) + lines
    sent = {}
    st = alerts.status()
    if lines and (st["email"] or st["teams"]):
        sent = alerts.send(f"Domain Search: {watch['domain']} needs attention", lines)
        if any(v == "sent" for v in sent.values()):
            store.mark_alerts_sent(watch["id"], [(r["target"], r["fingerprint"], c) for r, c in items]
                                   + ([reg_item] if reg_item else []))
    alert_record = {"lines": lines, "channels": sent}
    run_id = store.add_run(watch["id"], summarise(payload), changes, alert_record, payload)
    return run_id


def scheduler_loop():
    lock_path = os.path.join(store.DATA_DIR, "scheduler.lock")
    lock = open(lock_path, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)   # only one worker process schedules
    except OSError:
        lock.close()
        return
    while True:
        try:
            w = store.claim_due()
            if w:
                error = None
                try:
                    run_watch(w)
                except Exception as e:
                    error = f"{type(e).__name__}: {str(e)[:200]}"
                    log.warning("watch %s failed: %s", w["id"], error)
                store.finish_watch(w["id"], w["every_hours"], error)
                continue
        except Exception as e:  # keep the scheduler alive
            log.warning("scheduler error: %s", e)
        time.sleep(SCHEDULER_TICK)


_started = False


def start_scheduler():
    global _started
    if _started or os.environ.get("DISABLE_SCHEDULER") == "1":
        return
    _started = True
    threading.Thread(target=scheduler_loop, name="watch-scheduler", daemon=True).start()
