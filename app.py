"""Domain Search - list a domain's hostnames from Certificate Transparency logs, check their certificates and TLS
set-up, and watch chosen domains over time with expiry alerts.

Runs on this PC only. Searches are not stored; watched domains and their history are kept in the /data volume.
"""
from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge

import alerts
import heartbeat
import importer
import scanner
import security
import servercheck
import store
import watch
from scanner import SearchError

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

LOCAL_HOSTNAMES = {"localhost", "127.0.0.1"}

store.init()
watch.start_scheduler()
heartbeat.start()


# --------------------------------------------------------------- guards ---

@app.before_request
def local_only():
    """Serve only this PC's own page: blocks DNS rebinding, cross-site requests and HTML form posts."""
    if request.host.rsplit(":", 1)[0] not in LOCAL_HOSTNAMES:
        return jsonify({"ok": False, "error": "Forbidden host."}), 403
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("Origin")
        if origin is not None and origin != f"http://{request.host}":
            return jsonify({"ok": False, "error": "Cross-site request refused."}), 403
        if request.mimetype != "application/json":
            return jsonify({"ok": False, "error": "JSON requests only."}), 415


@app.after_request
def headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; script-src 'self'; style-src 'self'; "
                            "img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
                            "base-uri 'none'; form-action 'self'")
    if request.path.startswith("/api/") or request.path == "/search":
        resp.headers["Cache-Control"] = "no-store"
    return resp


def bad(msg, code=400):
    return jsonify({"ok": False, "error": msg}), code


def body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise SearchError("Expected a JSON object.")
    return data


def read_options(data):
    domain = scanner.normalise_domain(str(data.get("domain", "")))
    sources = [s for s in data.get("sources", []) if s in scanner.SOURCES] if isinstance(data.get("sources"), list) else []
    extra = scanner.parse_targets(data.get("extra_targets", "") if isinstance(data.get("extra_targets", ""), (str, list)) else "")
    names = scanner.parse_names(data.get("names", "") if isinstance(data.get("names", ""), (str, list)) else "")
    return domain, sources or list(scanner.SOURCES), extra, bool(data.get("health", True)), names


# --------------------------------------------------------------- routes ---

@app.get("/")
def index():
    return render_template("index.html", max_hosts=scanner.MAX_HOSTS, max_extra=scanner.MAX_EXTRA,
                           max_names=scanner.MAX_NAMES)


@app.post("/search")
def search():
    try:
        data = body()
        domain, sources, extra, health, names = read_options(data)
        check_tls = bool(data.get("check_tls", True))
        return jsonify({"ok": True, **scanner.run_search(domain, sources, extra, check_tls, health and check_tls, names)})
    except SearchError as e:
        return bad(str(e))
    except RequestEntityTooLarge:
        return bad("Request too large.", 413)
    except Exception as e:  # pragma: no cover
        return bad(f"Unexpected error: {type(e).__name__}", 500)


@app.post("/api/sc/host")
def sc_host():
    """SC (read-only security checks) on one host from the results. Nothing is stored."""
    try:
        data = body()
        host = str(data.get("host", "")).strip().lower()
        port = int(data.get("port", 443))
        if host.startswith("*."):
            raise SearchError("A wildcard name isn't a single host, so it can't be checked.")
        [(host, port)] = scanner.parse_targets([f"{host}:{port}"])
        return jsonify({"ok": True, **security.check_host(host, port, https=bool(data.get("https", True)),
                                                         login_page=data.get("login_page") is True)})
    except (SearchError, ValueError, TypeError) as e:
        return bad(str(e) if isinstance(e, SearchError) else "Invalid host.")
    except Exception as e:  # pragma: no cover
        return bad(f"Unexpected error: {type(e).__name__}", 500)


@app.post("/api/sc/domain")
def sc_domain():
    """Email DNS (SPF, DMARC, DKIM), CAA, email transport (MTA-STS, TLS-RPT, DANE), DNSSEC and subdomain takeover
    checks for the searched domain. The client sends the host names its search found. Nothing is stored."""
    try:
        data = body()
        domain = scanner.normalise_domain(str(data.get("domain", "")))
        hosts = data.get("hosts", [])
        hosts = [str(h).strip().lower()[:253] for h in hosts[:security.TAKEOVER_MAX_HOSTS]] if isinstance(hosts, list) else []
        return jsonify({"ok": True, **security.check_domain(domain, hosts)})
    except SearchError as e:
        return bad(str(e))
    except Exception as e:  # pragma: no cover
        return bad(f"Unexpected error: {type(e).__name__}", 500)


@app.get("/api/watches")
def watches_list():
    return jsonify({"ok": True, "watches": store.list_watches(), "alerts": alerts.status(),
                    "options": {"every_hours": watch.EVERY_HOURS, "thresholds": watch.THRESHOLDS}})


@app.post("/api/watches")
def watches_create():
    try:
        data = body()
        domain, sources, extra, health, names = read_options(data)
        every = int(data.get("every_hours", 24))
        thresholds = sorted({int(t) for t in data.get("thresholds", [30, 14, 7]) if int(t) in watch.THRESHOLDS}, reverse=True)
        if every not in watch.EVERY_HOURS:
            raise SearchError("Choose a schedule from the list.")
        if not thresholds:
            raise SearchError("Choose at least one alert point.")
        wid = store.create_watch(domain, sources, [list(t) for t in extra], health, every, thresholds, names)
        return jsonify({"ok": True, "id": wid}), 201
    except (SearchError, ValueError, TypeError) as e:
        return bad(str(e) if not isinstance(e, TypeError) else "Invalid watch settings.")


def _watch_or_404(watch_id):
    w = store.get_watch(watch_id)
    if not w:
        raise LookupError
    return w


@app.patch("/api/watches/<int:watch_id>")
def watches_update(watch_id):
    try:
        _watch_or_404(watch_id)
        data = body()
        fields = {}
        if "enabled" in data:
            fields["enabled"] = bool(data["enabled"])
        if "every_hours" in data:
            if int(data["every_hours"]) not in watch.EVERY_HOURS:
                raise SearchError("Choose a schedule from the list.")
            fields["every_hours"] = int(data["every_hours"])
        if "thresholds" in data:
            th = sorted({int(t) for t in data["thresholds"] if int(t) in watch.THRESHOLDS}, reverse=True)
            if not th:
                raise SearchError("Choose at least one alert point.")
            fields["thresholds"] = th
        store.update_watch(watch_id, **fields)
        return jsonify({"ok": True})
    except LookupError:
        return bad("Not found.", 404)
    except (SearchError, ValueError, TypeError) as e:
        return bad(str(e) if isinstance(e, SearchError) else "Invalid watch settings.")


@app.post("/api/watches/<int:watch_id>/run")
def watches_run(watch_id):
    try:
        _watch_or_404(watch_id)
    except LookupError:
        return bad("Not found.", 404)
    store.update_watch(watch_id, next_run=store.iso(store.now()))   # the scheduler picks it up within 30 s
    return jsonify({"ok": True, "queued": True}), 202


@app.delete("/api/watches/<int:watch_id>")
def watches_delete(watch_id):
    return jsonify({"ok": True}) if store.delete_watch(watch_id) else bad("Not found.", 404)


@app.get("/api/watches/<int:watch_id>/runs")
def watches_runs(watch_id):
    try:
        w = _watch_or_404(watch_id)
    except LookupError:
        return bad("Not found.", 404)
    return jsonify({"ok": True, "watch": w, "runs": store.list_runs(watch_id)})


@app.get("/api/runs/<int:run_id>")
def run_detail(run_id):
    run = store.get_run(run_id)
    return jsonify({"ok": True, **run}) if run else bad("Not found.", 404)


@app.post("/api/alerts/test")
def alerts_test():
    st = alerts.status()
    if not (st["email"] or st["teams"]):
        return bad("No alert channel is set up. Add the SMTP or Teams settings to .env and rebuild.")
    result = alerts.send("Domain Search: test alert", ["This is a test from Domain Search on this PC.",
                                                       "If you can read this, expiry alerts will reach you here."])
    return jsonify({"ok": all(v == "sent" for v in result.values()), "channels": result})


# ------------------------------------------------------------ heartbeat ---

def _monitor_or_404(monitor_id):
    m = store.get_monitor(monitor_id)
    if not m:
        raise LookupError
    return m


def _monitor_options():
    return {"every_minutes": heartbeat.EVERY_MINUTES, "fail_after": heartbeat.FAIL_AFTER,
            "headers": heartbeat.HEADER_CHECKS, "defaults": heartbeat.DEFAULTS,
            "cache_max_hours": heartbeat.CACHE_MAX_HOURS, "groups": store.monitor_groups(),
            "server_min_every": servercheck.MIN_EVERY_MINUTES, "max_monitors": store.MAX_MONITORS}


@app.get("/api/monitors")
def monitors_list():
    return jsonify({"ok": True, "monitors": store.list_monitors(), "alerts": alerts.status(),
                    "options": _monitor_options()})


@app.post("/api/monitors")
def monitors_create():
    try:
        mid = store.create_monitor(**heartbeat.read_settings(body()))
        return jsonify({"ok": True, "id": mid}), 201
    except (SearchError, ValueError) as e:
        return bad(str(e))
    except TypeError:
        return bad("Invalid heartbeat settings.")


@app.post("/api/monitors/test")
def monitors_test():
    """Check an address once with the given settings, without saving anything."""
    try:
        settings = heartbeat.read_settings({**body(), "name": "test"})
        return jsonify({"ok": True, "result": heartbeat.check(settings)})
    except (SearchError, ValueError) as e:
        return bad(str(e))
    except TypeError:
        return bad("Invalid heartbeat settings.")


@app.patch("/api/monitors/<int:monitor_id>")
def monitors_update(monitor_id):
    try:
        m = _monitor_or_404(monitor_id)
        data = body()
        fields = heartbeat.read_settings(data, partial=True)
        heartbeat.check_server_rules(fields.get("kind", m.get("kind")), fields.get("every_minutes", m["every_minutes"]))
        if data.get("accept_scripts") is True:   # the current page scripts become the approved set
            last = (m.get("last_result") or {}).get("scripts")
            fields["scripts_baseline"] = last
            fields["warn_alerted"] = ""
        if "watch_scripts" in fields and not fields["watch_scripts"]:
            fields["scripts_baseline"] = None
        if "enabled" in fields and fields["enabled"] != m["enabled"]:
            if fields["enabled"]:   # resuming: check straight away
                fields["next_run"], fields["paused_at"] = store.iso(store.now()), None
            else:
                fields["paused_at"] = store.iso(store.now())
        store.update_monitor(monitor_id, **fields)
        return jsonify({"ok": True})
    except LookupError:
        return bad("Not found.", 404)
    except (SearchError, ValueError) as e:
        return bad(str(e))
    except TypeError:
        return bad("Invalid heartbeat settings.")


@app.post("/api/monitors/import")
def monitors_import():
    """Preview (apply false) or add (apply true) a pasted or CSV list of web addresses, servers and domains."""
    try:
        data = body()
        every = int(data.get("every_minutes", heartbeat.DEFAULTS["every_minutes"]))
        fail_after = int(data.get("fail_after", heartbeat.DEFAULTS["fail_after"]))
        if every not in heartbeat.EVERY_MINUTES or fail_after not in heartbeat.FAIL_AFTER:
            raise ValueError("Choose the schedule and alert setting from the lists.")
        items = importer.parse(data.get("text"), {"every_minutes": every, "group_name": heartbeat.clean_group(data.get("group_name"))},
                               store.monitor_urls(), store.watch_domains())
        created = 0
        if data.get("apply") is True:
            for it in items:
                if it["status"] != "ready":
                    continue
                try:
                    if it["kind"] == "domain":
                        store.create_watch(it["url"], list(scanner.SOURCES), [], True, 24, [30, 14, 7])
                    else:
                        d = heartbeat.DEFAULTS
                        store.create_monitor(name=it["name"] or it["address"], url=it["url"],
                                             kind="tcp" if it["kind"] == "server" else "http",
                                             group_name=it["group_name"], every_minutes=it["every_minutes"],
                                             expect_status=d["expect_status"], expect_text="", max_ms=d["max_ms"],
                                             fail_after=fail_after, headers=[])
                    it["status"], created = "added", created + 1
                except ValueError as e:
                    it["status"], it["message"] = "error", str(e)
        return jsonify({"ok": True, "items": items, "created": created})
    except (SearchError, ValueError) as e:
        return bad(str(e))
    except TypeError:
        return bad("Invalid import settings.")


@app.post("/api/monitors/<int:monitor_id>/run")
def monitors_run(monitor_id):
    try:
        _monitor_or_404(monitor_id)
    except LookupError:
        return bad("Not found.", 404)
    store.update_monitor(monitor_id, next_run=store.iso(store.now()))   # picked up within a few seconds
    return jsonify({"ok": True, "queued": True}), 202


@app.delete("/api/monitors/<int:monitor_id>")
def monitors_delete(monitor_id):
    return jsonify({"ok": True}) if store.delete_monitor(monitor_id) else bad("Not found.", 404)


@app.get("/api/monitors/<int:monitor_id>/history")
def monitors_history(monitor_id):
    try:
        m = _monitor_or_404(monitor_id)
    except LookupError:
        return bad("Not found.", 404)
    return jsonify({"ok": True, "monitor": m, **store.monitor_history(monitor_id)})


@app.errorhandler(RequestEntityTooLarge)
def too_large(_):
    return bad("Request too large.", 413)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
