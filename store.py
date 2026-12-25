"""SQLite storage for the watchlist: saved domains, run history and sent alerts.

The database lives in the Docker volume mounted at DATA_DIR (default /data). It holds certificate and
host information about your systems, so treat the volume and any copies of it as confidential.
"""
import json
import os
import sqlite3
import zlib
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "domain-search.db")
KEEP_RUNS = 60          # history kept per watched domain
MAX_WATCHES = 50
RUN_STALE_AFTER = timedelta(hours=1)

SCHEMA = """
CREATE TABLE IF NOT EXISTS watches (
  id INTEGER PRIMARY KEY, domain TEXT NOT NULL, sources TEXT NOT NULL, extra TEXT NOT NULL,
  health INTEGER NOT NULL, every_hours INTEGER NOT NULL, thresholds TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL, last_run TEXT, next_run TEXT NOT NULL,
  running_since TEXT, last_error TEXT);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY, watch_id INTEGER NOT NULL REFERENCES watches(id) ON DELETE CASCADE,
  at TEXT NOT NULL, summary TEXT NOT NULL, changes TEXT NOT NULL, alerts TEXT NOT NULL, payload BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS runs_watch ON runs(watch_id, id);
CREATE TABLE IF NOT EXISTS alerts_sent (
  watch_id INTEGER NOT NULL REFERENCES watches(id) ON DELETE CASCADE, target TEXT NOT NULL,
  fingerprint TEXT NOT NULL, threshold INTEGER NOT NULL, sent_at TEXT NOT NULL,
  PRIMARY KEY (watch_id, target, fingerprint, threshold));
CREATE TABLE IF NOT EXISTS monitors (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, url TEXT NOT NULL, every_minutes INTEGER NOT NULL,
  expect_status TEXT NOT NULL, expect_text TEXT NOT NULL DEFAULT '', max_ms INTEGER NOT NULL,
  fail_after INTEGER NOT NULL, headers TEXT NOT NULL DEFAULT '[]', enabled INTEGER NOT NULL DEFAULT 1,
  created TEXT NOT NULL, next_run TEXT NOT NULL, running_since TEXT,
  state TEXT NOT NULL DEFAULT 'unknown', fails INTEGER NOT NULL DEFAULT 0,
  last_check TEXT, last_ok TEXT, last_result TEXT, warnings TEXT NOT NULL DEFAULT '[]',
  warn_alerted TEXT NOT NULL DEFAULT '', expect_cache INTEGER NOT NULL DEFAULT 0,
  cache_max_hours INTEGER NOT NULL DEFAULT 0, watch_scripts INTEGER NOT NULL DEFAULT 0, scripts_baseline TEXT);
CREATE TABLE IF NOT EXISTS beats (
  id INTEGER PRIMARY KEY, monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
  at TEXT NOT NULL, ok INTEGER NOT NULL, slow INTEGER NOT NULL, status INTEGER, ms INTEGER, problem TEXT NOT NULL,
  cache TEXT);
CREATE INDEX IF NOT EXISTS beats_mon_at ON beats(monitor_id, at);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY, monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
  started TEXT NOT NULL, ended TEXT, reason TEXT NOT NULL, alert_down TEXT, alert_up TEXT);
CREATE INDEX IF NOT EXISTS incidents_mon ON incidents(monitor_id, id);
"""

MAX_MONITORS = 300
KEEP_BEATS = timedelta(days=14)     # heartbeat check history per monitor
KEEP_INCIDENTS = 100                # outages kept per monitor
MONITOR_STALE_AFTER = timedelta(minutes=10)


def now():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def db():
    con = sqlite3.connect(DB_PATH, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    try:
        yield con
        con.commit()
    finally:
        con.close()


@contextmanager
def _init_lock():
    """Only one process sets up the database at a time. Both gunicorn workers call init() at start-up, and on a
    brand-new database the second one failed with "database is locked" while the first switched to WAL."""
    try:
        import fcntl
    except ImportError:          # Windows (tests run outside Docker): one process, nothing to lock
        yield
        return
    with open(os.path.join(DATA_DIR, ".init.lock"), "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def init():
    os.makedirs(DATA_DIR, exist_ok=True)
    with _init_lock():
        _init_schema()


def _init_schema():
    with db() as con:
        con.execute("PRAGMA journal_mode = WAL")
        con.executescript(SCHEMA)
        cols = {r[1] for r in con.execute("PRAGMA table_info(watches)")}
        if "names" not in cols:   # added with the "names to try" option
            con.execute("ALTER TABLE watches ADD COLUMN names TEXT NOT NULL DEFAULT '[]'")
        # added with the heartbeat page-cache checks; init() holds a lock, but keep tolerating a duplicate column
        for table, col, ddl in (("monitors", "expect_cache", "INTEGER NOT NULL DEFAULT 0"),
                                ("monitors", "cache_max_hours", "INTEGER NOT NULL DEFAULT 0"),
                                ("beats", "cache", "TEXT"),
                                ("monitors", "watch_scripts", "INTEGER NOT NULL DEFAULT 0"),
                                ("monitors", "scripts_baseline", "TEXT"),
                                ("monitors", "paused_at", "TEXT"),
                                ("monitors", "kind", "TEXT NOT NULL DEFAULT 'http'"),
                                ("monitors", "group_name", "TEXT NOT NULL DEFAULT ''")):
            if col not in {r[1] for r in con.execute(f"PRAGMA table_info({table})")}:
                try:
                    con.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")
                except sqlite3.OperationalError as e:
                    if "duplicate column" not in str(e):
                        raise
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass


def _watch(row):
    w = dict(row)
    for k in ("sources", "extra", "thresholds", "names"):
        w[k] = json.loads(w.get(k) or "[]")
    w["health"], w["enabled"] = bool(w["health"]), bool(w["enabled"])
    return w


def list_watches():
    with db() as con:
        rows = con.execute("SELECT * FROM watches ORDER BY domain, id").fetchall()
        out = []
        for r in rows:
            w = _watch(r)
            last = con.execute("SELECT id, at, summary, changes, alerts FROM runs WHERE watch_id=? ORDER BY id DESC LIMIT 1",
                               (w["id"],)).fetchone()
            w["latest"] = ({"run_id": last["id"], "at": last["at"], "summary": json.loads(last["summary"]),
                            "changes": json.loads(last["changes"]), "alerts": json.loads(last["alerts"])} if last else None)
            out.append(w)
        return out


def get_watch(watch_id):
    with db() as con:
        r = con.execute("SELECT * FROM watches WHERE id=?", (watch_id,)).fetchone()
        return _watch(r) if r else None


def create_watch(domain, sources, extra, health, every_hours, thresholds, names=()):
    with db() as con:
        if con.execute("SELECT COUNT(*) FROM watches").fetchone()[0] >= MAX_WATCHES:
            raise ValueError(f"The watchlist is full ({MAX_WATCHES} domains). Remove one first.")
        cur = con.execute(
            "INSERT INTO watches (domain, sources, extra, health, every_hours, thresholds, created, next_run, names) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (domain, json.dumps(sources), json.dumps(extra), int(health), every_hours, json.dumps(thresholds),
             iso(now()), iso(now()), json.dumps(list(names))))
        return cur.lastrowid


def update_watch(watch_id, **fields):
    allowed = {"enabled", "every_hours", "thresholds", "next_run"}
    sets, vals = [], []
    for k, v in fields.items():
        if k not in allowed:
            continue
        sets.append(f"{k}=?")
        vals.append(json.dumps(v) if k == "thresholds" else int(v) if k == "enabled" else v)
    if not sets:
        return
    with db() as con:
        con.execute(f"UPDATE watches SET {', '.join(sets)} WHERE id=?", (*vals, watch_id))


def delete_watch(watch_id):
    with db() as con:
        return con.execute("DELETE FROM watches WHERE id=?", (watch_id,)).rowcount


def claim_due():
    """Atomically pick one due, idle watch and mark it running. Returns the watch or None."""
    t = now()
    with db() as con:
        con.execute("BEGIN IMMEDIATE")
        row = con.execute(
            "SELECT * FROM watches WHERE enabled=1 AND next_run<=? AND (running_since IS NULL OR running_since<?) "
            "ORDER BY next_run LIMIT 1", (iso(t), iso(t - RUN_STALE_AFTER))).fetchone()
        if not row:
            return None
        con.execute("UPDATE watches SET running_since=? WHERE id=?", (iso(t), row["id"]))
        return _watch(row)


def finish_watch(watch_id, every_hours, error=None):
    t = now()
    with db() as con:
        con.execute("UPDATE watches SET running_since=NULL, last_run=?, next_run=?, last_error=? WHERE id=?",
                    (iso(t), iso(t + timedelta(hours=every_hours)), error, watch_id))


def add_run(watch_id, summary, changes, alerts, payload):
    blob = zlib.compress(json.dumps(payload, separators=(",", ":")).encode(), 6)
    with db() as con:
        cur = con.execute("INSERT INTO runs (watch_id, at, summary, changes, alerts, payload) VALUES (?,?,?,?,?,?)",
                          (watch_id, iso(now()), json.dumps(summary), json.dumps(changes), json.dumps(alerts), blob))
        con.execute("DELETE FROM runs WHERE watch_id=? AND id NOT IN "
                    "(SELECT id FROM runs WHERE watch_id=? ORDER BY id DESC LIMIT ?)", (watch_id, watch_id, KEEP_RUNS))
        return cur.lastrowid


def list_runs(watch_id):
    with db() as con:
        rows = con.execute("SELECT id, at, summary, changes, alerts FROM runs WHERE watch_id=? ORDER BY id DESC",
                           (watch_id,)).fetchall()
        return [{"id": r["id"], "at": r["at"], "summary": json.loads(r["summary"]), "changes": json.loads(r["changes"]),
                 "alerts": json.loads(r["alerts"])} for r in rows]


def get_run(run_id):
    with db() as con:
        r = con.execute("SELECT r.id, r.at, r.watch_id, r.payload, w.domain FROM runs r JOIN watches w ON w.id=r.watch_id "
                        "WHERE r.id=?", (run_id,)).fetchone()
        if not r:
            return None
        payload = json.loads(zlib.decompress(r["payload"]))
        payload.update(run_id=r["id"], run_at=r["at"], watch_id=r["watch_id"])
        return payload


def previous_payload(watch_id):
    with db() as con:
        r = con.execute("SELECT payload FROM runs WHERE watch_id=? ORDER BY id DESC LIMIT 1", (watch_id,)).fetchone()
        return json.loads(zlib.decompress(r["payload"])) if r else None


def alert_already_sent(watch_id, target, fingerprint, threshold):
    with db() as con:
        return con.execute("SELECT 1 FROM alerts_sent WHERE watch_id=? AND target=? AND fingerprint=? AND threshold=?",
                           (watch_id, target, fingerprint, threshold)).fetchone() is not None


def mark_alerts_sent(watch_id, items):
    with db() as con:
        con.executemany("INSERT OR IGNORE INTO alerts_sent VALUES (?,?,?,?,?)",
                        [(watch_id, t, fp, th, iso(now())) for t, fp, th in items])


# ------------------------------------------------------------- heartbeat ---

MONITOR_FIELDS = ("name", "url", "every_minutes", "expect_status", "expect_text", "max_ms", "fail_after", "headers",
                  "enabled", "expect_cache", "cache_max_hours", "watch_scripts", "kind", "group_name")
STATE_FIELDS = ("state", "fails", "last_check", "last_ok", "last_result", "warnings", "warn_alerted", "running_since",
                "next_run", "scripts_baseline", "paused_at")
JSON_FIELDS = ("headers", "last_result", "warnings", "scripts_baseline")


def _monitor(row):
    m = dict(row)
    m["headers"] = json.loads(m.get("headers") or "[]")
    m["warnings"] = json.loads(m.get("warnings") or "[]")
    m["last_result"] = json.loads(m["last_result"]) if m.get("last_result") else None
    m["enabled"] = bool(m["enabled"])
    m["expect_cache"] = bool(m.get("expect_cache"))
    m["watch_scripts"] = bool(m.get("watch_scripts"))
    m["scripts_baseline"] = json.loads(m["scripts_baseline"]) if m.get("scripts_baseline") else None
    return m


def _encode(k, v):
    if k in JSON_FIELDS:
        return json.dumps(v)
    if k in ("enabled", "expect_cache", "watch_scripts"):
        return int(bool(v))
    return v


def _stats(con, m, t):
    for key, hours in (("day", 24), ("week", 168)):
        c = con.execute("SELECT COUNT(*), SUM(ok), AVG(ms) FROM beats WHERE monitor_id=? AND at>=?",
                        (m["id"], iso(t - timedelta(hours=hours)))).fetchone()
        m[f"uptime_{key}"] = round(100.0 * c[1] / c[0], 2) if c[0] else None
        m[f"checks_{key}"] = c[0]
        if key == "day":
            m["avg_ms_day"] = int(c[2]) if c[2] is not None else None
            h = con.execute("SELECT COUNT(*), SUM(cache='hit') FROM beats WHERE monitor_id=? AND at>=? AND cache IS NOT NULL",
                            (m["id"], iso(t - timedelta(hours=hours)))).fetchone()
            m["cache_hits_day"] = round(100.0 * h[1] / h[0]) if h[0] else None
    m["recent"] = [dict(b) for b in con.execute(
        "SELECT at, ok, slow, status, ms, problem, cache FROM beats WHERE monitor_id=? ORDER BY id DESC LIMIT 60", (m["id"],))][::-1]
    inc = con.execute("SELECT started, reason FROM incidents WHERE monitor_id=? AND ended IS NULL ORDER BY id DESC LIMIT 1",
                      (m["id"],)).fetchone()
    m["down_since"] = inc["started"] if inc else None
    return m


def list_monitors():
    t = now()
    with db() as con:
        rows = con.execute("SELECT * FROM monitors ORDER BY group_name COLLATE NOCASE, name COLLATE NOCASE, id").fetchall()
        return [_stats(con, _monitor(r), t) for r in rows]


def monitor_urls():
    with db() as con:
        return {r[0] for r in con.execute("SELECT url FROM monitors")}


def monitor_groups():
    with db() as con:
        return [r[0] for r in con.execute(
            "SELECT DISTINCT group_name FROM monitors WHERE group_name<>'' ORDER BY group_name COLLATE NOCASE")]


def watch_domains():
    with db() as con:
        return {r[0] for r in con.execute("SELECT domain FROM watches")}


def get_monitor(monitor_id):
    with db() as con:
        r = con.execute("SELECT * FROM monitors WHERE id=?", (monitor_id,)).fetchone()
        return _monitor(r) if r else None


def create_monitor(**fields):
    with db() as con:
        if con.execute("SELECT COUNT(*) FROM monitors").fetchone()[0] >= MAX_MONITORS:
            raise ValueError(f"The heartbeat list is full ({MAX_MONITORS} items). Remove one first.")
        keys = [k for k in MONITOR_FIELDS if k in fields]
        cur = con.execute(
            f"INSERT INTO monitors ({', '.join(keys)}, created, next_run) VALUES ({', '.join('?' * len(keys))}, ?, ?)",
            (*[_encode(k, fields[k]) for k in keys], iso(now()), iso(now())))
        return cur.lastrowid


def update_monitor(monitor_id, **fields):
    sets = [(k, _encode(k, v)) for k, v in fields.items() if k in MONITOR_FIELDS or k in STATE_FIELDS]
    if not sets:
        return
    with db() as con:
        con.execute(f"UPDATE monitors SET {', '.join(k + '=?' for k, _ in sets)} WHERE id=?",
                    (*[v for _, v in sets], monitor_id))


def delete_monitor(monitor_id):
    with db() as con:
        return con.execute("DELETE FROM monitors WHERE id=?", (monitor_id,)).rowcount


def claim_due_monitors(limit):
    """Atomically pick up to `limit` due, idle monitors and mark them running."""
    if limit <= 0:
        return []
    t = now()
    with db() as con:
        con.execute("BEGIN IMMEDIATE")
        rows = con.execute(
            "SELECT * FROM monitors WHERE enabled=1 AND next_run<=? AND (running_since IS NULL OR running_since<?) "
            "ORDER BY next_run LIMIT ?", (iso(t), iso(t - MONITOR_STALE_AFTER), limit)).fetchall()
        con.executemany("UPDATE monitors SET running_since=? WHERE id=?", [(iso(t), r["id"]) for r in rows])
        return [_monitor(r) for r in rows]


def add_beat(monitor_id, at, ok, slow, status, ms, problem, cache=None):
    with db() as con:
        con.execute("INSERT INTO beats (monitor_id, at, ok, slow, status, ms, problem, cache) VALUES (?,?,?,?,?,?,?,?)",
                    (monitor_id, at, int(ok), int(slow), status, ms, problem, cache))
        con.execute("DELETE FROM beats WHERE monitor_id=? AND at<?", (monitor_id, iso(now() - KEEP_BEATS)))


def open_incident(monitor_id, at, reason):
    with db() as con:
        cur = con.execute("INSERT INTO incidents (monitor_id, started, reason) VALUES (?,?,?)", (monitor_id, at, reason))
        con.execute("DELETE FROM incidents WHERE monitor_id=? AND id NOT IN "
                    "(SELECT id FROM incidents WHERE monitor_id=? ORDER BY id DESC LIMIT ?)",
                    (monitor_id, monitor_id, KEEP_INCIDENTS))
        return cur.lastrowid


def close_incident(monitor_id, at):
    """Close the open outage. Returns (incident id, started) or (None, None)."""
    with db() as con:
        r = con.execute("SELECT id, started FROM incidents WHERE monitor_id=? AND ended IS NULL ORDER BY id DESC LIMIT 1",
                        (monitor_id,)).fetchone()
        if not r:
            return None, None
        con.execute("UPDATE incidents SET ended=? WHERE id=?", (at, r["id"]))
        return r["id"], r["started"]


def note_incident_alert(incident_id, which, outcome):
    col = {"down": "alert_down", "up": "alert_up"}[which]
    with db() as con:
        con.execute(f"UPDATE incidents SET {col}=? WHERE id=?", (json.dumps(outcome), incident_id))


def monitor_history(monitor_id, days=14):
    t = now()
    with db() as con:
        incidents = [dict(r) for r in con.execute(
            "SELECT id, started, ended, reason, alert_down, alert_up FROM incidents WHERE monitor_id=? "
            "ORDER BY id DESC LIMIT 50", (monitor_id,))]
        for i in incidents:
            for k in ("alert_down", "alert_up"):
                i[k] = json.loads(i[k]) if i[k] else None
        failures = [dict(r) for r in con.execute(
            "SELECT at, status, ms, problem FROM beats WHERE monitor_id=? AND ok=0 ORDER BY id DESC LIMIT 50", (monitor_id,))]
        daily = [{"day": r[0], "checks": r[1], "up": r[2], "avg_ms": int(r[3]) if r[3] is not None else None,
                  "cache_checks": r[4], "cache_hits": r[5]}
                 for r in con.execute(
                     "SELECT substr(at, 1, 10) d, COUNT(*), SUM(ok), AVG(ms), COUNT(cache), SUM(cache='hit') "
                     "FROM beats WHERE monitor_id=? AND at>=? "
                     "GROUP BY d ORDER BY d DESC", (monitor_id, iso(t - timedelta(days=days))))]
        return {"incidents": incidents, "failures": failures, "daily": daily}
