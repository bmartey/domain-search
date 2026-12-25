"""Regression tests for SC run-4 findings 1 and 2 (overall deadlines) and Heartbeat pause/resume.

Loopback dummy servers only; nothing outside this machine is contacted. Run inside the app image, offline:

  docker run --rm --network none --read-only --tmpfs /tmp -e DATA_DIR=/tmp -e DISABLE_SCHEDULER=1 \
    -v <app>/tests:/t:ro --entrypoint python domain-search:latest -u /t/test_slow_peers.py
"""
import os
import socket
import sys
import threading
import time

os.environ.setdefault("DATA_DIR", "/tmp")
os.environ["DISABLE_SCHEDULER"] = "1"
sys.path.insert(0, "/app")

import heartbeat   # noqa: E402
import tlsprobe    # noqa: E402

heartbeat.DEADLINE = 5     # shortened so the suite runs quickly; production values are 30 s and 8 s
tlsprobe.DEADLINE = 3
FAILS = []


def ok(cond, label):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        FAILS.append(label)


def serve(handler):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)

    def run():
        while True:
            c, _ = srv.accept()
            threading.Thread(target=handler, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


def guarded(fn):
    def h(c):
        try:
            fn(c)
        except OSError:
            pass
        finally:
            c.close()
    return h


def read_request(c):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = c.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


@guarded
def tls_drip(c):           # TLS record header claiming 16,000 bytes, then one byte a second
    c.recv(4096)
    c.sendall(b"\x16\x03\x03\x3e\x80")
    for _ in range(60):
        time.sleep(1)
        c.sendall(b"\x02")


@guarded
def tls_refuse(c):
    c.recv(4096)


@guarded
def body_drip(c):          # headers at once, then the body a byte a second
    read_request(c)
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 100000\r\n\r\n")
    for _ in range(60):
        time.sleep(1)
        c.sendall(b"x")


@guarded
def header_drip(c):        # status line, then header bytes a second apart
    read_request(c)
    c.sendall(b"HTTP/1.1 200 OK\r\n")
    for _ in range(60):
        time.sleep(1)
        c.sendall(b"X")


def make_redirect_slow(port_box):
    @guarded
    def h(c):              # every answer is a same-host redirect, each taking 2 s
        read_request(c)
        time.sleep(2)
        c.sendall(f"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{port_box[0]}/next\r\n"
                  "Content-Length: 0\r\nConnection: close\r\n\r\n".encode())
    return h


@guarded
def fast_ok(c):
    read_request(c)
    page = b"<html><body>hello heartbeat</body></html>"
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + str(len(page)).encode()
              + b"\r\nConnection: close\r\n\r\n" + page)


def timed(fn, cap):
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("r", fn()), daemon=True)
    t0 = time.monotonic()
    t.start()
    t.join(cap)
    return (None if t.is_alive() else box.get("r")), time.monotonic() - t0, t.is_alive()


def mon(port, path="/", **kw):
    return {"url": f"http://127.0.0.1:{port}{path}", "expect_status": "200-399", "max_ms": 30000, **kw}


# ---- finding 2: TLS cipher probe -------------------------------------------------------------------------
r, took, alive = timed(lambda: tlsprobe.accepts("127.0.0.1", serve(tls_drip), "dummy.test", [0x002F]), 20)
ok(not alive and r is None and took < tlsprobe.DEADLINE + 2,
   f"cipher probe against a dripping server stops at its deadline ({took:.1f} s, result {r!r})")
r, took, alive = timed(lambda: tlsprobe.accepts("127.0.0.1", serve(tls_refuse), "dummy.test", [0x002F]), 20)
ok(not alive and r is False and took < 2, f"cipher probe still reports a refusal as refused ({took:.1f} s)")

# ---- finding 1: Heartbeat check ---------------------------------------------------------------------------
for label, handler in (("body", body_drip), ("headers", header_drip)):
    r, took, alive = timed(lambda h=handler: heartbeat.check(mon(serve(h))), 30)
    ok(not alive and took < heartbeat.DEADLINE + 2 and r and any("No complete answer" in p for p in r["problems"]),
       f"Heartbeat check against a site dripping its {label} stops at the deadline ({took:.1f} s, "
       f"{r and r['problems']})")

box = [0]
box[0] = serve(make_redirect_slow(box))
r, took, alive = timed(lambda: heartbeat.check(mon(box[0])), 30)
ok(not alive and took < heartbeat.DEADLINE + 3 and r and any("No complete answer" in p for p in r["problems"]),
   f"the deadline covers the whole redirect chain ({took:.1f} s, {r and r['problems']})")

r, took, alive = timed(lambda: heartbeat.check(mon(serve(fast_ok), expect_text="hello heartbeat")), 15)
ok(not alive and r and not r["problems"] and r["status"] == 200, f"a normal site still checks OK ({took:.2f} s)")

before = threading.active_count()
for _ in range(3):
    heartbeat.check(mon(serve(fast_ok)))
time.sleep(0.3)
ok(threading.active_count() <= before + 3, "deadline timers are cancelled after each check")

# ---- Heartbeat pause and resume ---------------------------------------------------------------------------
import app as webapp   # noqa: E402
import store           # noqa: E402

cl = webapp.app.test_client()
H = {"Host": "localhost:8098", "Origin": "http://localhost:8098"}
mid = store.create_monitor(name="Dummy", url="http://127.0.0.1:9/", every_minutes=5, expect_status="200-399",
                           expect_text="", max_ms=5000, fail_after=2, headers=[])
due = lambda: [m["id"] for m in store.claim_due_monitors(8)]
res = cl.patch(f"/api/monitors/{mid}", json={"enabled": False}, headers=H)
m = store.get_monitor(mid)
ok(res.status_code == 200 and not m["enabled"] and m["paused_at"], "Pause turns the site off and records when")
ok(mid not in due(), "a paused site is not picked up for checks")
cl.post(f"/api/monitors/{mid}/run", json={}, headers=H)
ok(mid not in due(), "Check now does not run a paused site")
listed = cl.get("/api/monitors", headers=H).get_json()["monitors"]
ok(any(x["id"] == mid and x["paused_at"] and not x["enabled"] for x in listed), "the list shows the paused time")
res = cl.patch(f"/api/monitors/{mid}", json={"enabled": True}, headers=H)
m = store.get_monitor(mid)
ok(res.status_code == 200 and m["enabled"] and m["paused_at"] is None, "Resume turns the site back on")
ok(mid in due(), "a resumed site is checked straight away")
store.update_monitor(mid, running_since=None)
res = cl.patch(f"/api/monitors/{mid}", json={"enabled": False}, headers={"Host": "localhost:8098",
                                                                           "Origin": "http://evil.test"})
ok(res.status_code == 403 and store.get_monitor(mid)["enabled"], "a cross-site pause is refused")

# paused while a check is running: the result is kept, no alert and no state change
store.update_monitor(mid, enabled=False)
sent = []
heartbeat._send = lambda *a: sent.append(a) or {}
heartbeat.check = lambda m: {"status": None, "ms": 5, "bytes": 0, "final_url": None, "problems": ["Connection refused"],
                             "warnings": [], "warn_codes": [], "slow": False, "cache": None}
before = store.get_monitor(mid)
heartbeat.process({**before, "enabled": True, "fails": 5, "fail_after": 1})
after = store.get_monitor(mid)
ok(not sent and after["state"] == before["state"] and after["fails"] == before["fails"] and not after["running_since"],
   "a check that finishes after Pause sends no alert and changes no state")

print(f"\n{'ALL PASSED' if not FAILS else str(len(FAILS)) + ' FAILED'}")
sys.exit(1 if FAILS else 0)
