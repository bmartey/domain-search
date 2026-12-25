"""Tests for server (port) checks, bulk import and groups. Loopback dummy servers only; nothing outside this machine.

  docker run --rm --network none --read-only --tmpfs /tmp -e DATA_DIR=/tmp -e DISABLE_SCHEDULER=1 \
    -v <app>/tests:/t:ro --entrypoint python domain-search:latest -u /t/test_servers_import.py
"""
import datetime
import os
import socket
import ssl
import sys
import tempfile
import threading
import time

os.environ.setdefault("DATA_DIR", "/tmp")
os.environ["DISABLE_SCHEDULER"] = "1"
sys.path.insert(0, "/app")

import servercheck   # noqa: E402

FAILS = []


def ok(cond, label):
    print(("PASS " if cond else "FAIL ") + label)
    if not cond:
        FAILS.append(label)


def serve(handler, wrap=None):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)

    def run():
        while True:
            c, _ = srv.accept()

            def h(c=c):
                try:
                    if wrap:
                        c = wrap(c)
                    handler(c)
                except (OSError, ssl.SSLError):
                    pass
                finally:
                    try:
                        c.close()
                    except OSError:
                        pass
            threading.Thread(target=h, daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


got = {}


def greeter(greeting, record):
    def h(c):
        c.sendall(greeting)
        c.settimeout(3)
        try:
            got[record] = c.recv(200)
        except OSError:
            got[record] = b""
    return h


def run(port, proto=None, tls=False, **mon):
    if proto:
        servercheck.PROTOCOLS[port] = proto
    if tls:
        servercheck.TLS_PORTS.add(port)
    return servercheck.check({"url": f"tcp://127.0.0.1:{port}", "max_ms": 5000, **mon})


# ---- protocols: a healthy greeting, and a polite goodbye ----------------------------------------------------------
r = run(serve(greeter(b"SSH-2.0-OpenSSH_9.6\r\n", "ssh")), "ssh")
time.sleep(0.3)
ok(not r["problems"] and r["detail"].startswith("SSH-2.0") and got.get("ssh", b"").startswith(b"SSH-2.0-DomainSearch"),
   f"SSH: greeting read, our identification sent, no sign-in ({r['detail']})")
r = run(serve(greeter(b"220 mail.example.test ESMTP\r\n", "smtp")), "smtp")
time.sleep(0.3)
ok(not r["problems"] and got.get("smtp") == b"QUIT\r\n", "SMTP: 220 greeting, then QUIT")
r = run(serve(greeter(b"554 no service\r\n", "smtp554")), "smtp")
ok(not r["problems"] and any("refuses" in w for w in r["warnings"]), "SMTP 554: up but warned")
r = run(serve(greeter(b"+OK POP3 ready\r\n", "pop")), "pop3")
time.sleep(0.3)
ok(not r["problems"] and got.get("pop") == b"QUIT\r\n", "POP3: +OK, then QUIT")
r = run(serve(greeter(b"* OK IMAP4rev1 ready\r\n", "imap")), "imap")
time.sleep(0.3)
ok(not r["problems"] and got.get("imap") == b"a1 LOGOUT\r\n", "IMAP: * OK, then LOGOUT")
r = run(serve(greeter(b"hello\r\n", "wrong")), "ssh")
ok(r["problems"] and "not with an SSH greeting" in r["problems"][0], "a wrong greeting counts as a problem")


def pg(c):
    data = c.recv(8)
    got["pg"] = data
    c.sendall(b"N")


r = run(serve(pg), "postgres")
ok(not r["problems"] and r["detail"].startswith("PostgreSQL") and got["pg"] == b"\x00\x00\x00\x08\x04\xd2\x16\x2f",
   "PostgreSQL: SSLRequest answered, nothing else sent")


def silent(c):
    time.sleep(2)


r = run(serve(silent))
ok(not r["problems"] and r["ms"] is not None, "a plain port (e.g. Remote Desktop) is up when it accepts the connection")

# ---- MySQL / MariaDB are left alone -----------------------------------------------------------------------------
my = b"\x4a\x00\x00\x00\x0a8.0.36\x00" + b"\x00" * 60
r = run(serve(lambda c: (c.sendall(my), time.sleep(1))))
ok(r.get("pause") and "MySQL" in r["problems"][0], "a MySQL greeting on an unusual port pauses the check with a reason")
r = servercheck.check({"url": "tcp://127.0.0.1:3306", "max_ms": 5000})
ok(r.get("pause") and r["ms"] is None, "port 3306 is never connected to")

# ---- failures -----------------------------------------------------------------------------------------------------
s = socket.socket(); s.bind(("127.0.0.1", 0)); closed = s.getsockname()[1]; s.close()
r = servercheck.check({"url": f"tcp://127.0.0.1:{closed}", "max_ms": 5000})
ok(r["problems"] and "refused" in r["problems"][0].lower(), f"closed port: {r['problems']}")
r = servercheck.check({"url": "tcp://no-such-host.invalid:22", "max_ms": 5000})
ok(r["problems"] and ("DNS" in r["problems"][0] or "connect" in r["problems"][0].lower()), f"unknown name: {r['problems']}")


def drip(c):
    c.sendall(b"SSH-")
    for _ in range(60):
        time.sleep(1)
        c.sendall(b"x")


servercheck.DEADLINE = 4
t0 = time.monotonic()
r = run(serve(drip), "ssh")
took = time.monotonic() - t0
ok(r["problems"] and took < 6, f"a dripping greeting stops at the deadline ({took:.1f} s, {r['problems']})")
servercheck.DEADLINE = 30

# ---- TLS: certificate expiry --------------------------------------------------------------------------------------
from cryptography import x509   # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization   # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec   # noqa: E402


def tls_server(days):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "dummy.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=30))
            .not_valid_after(now + datetime.timedelta(days=days)).sign(key, hashes.SHA256()))
    d = tempfile.mkdtemp()
    cf, kf = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    open(cf, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    open(kf, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cf, kf)
    return serve(lambda c: (c.recv(10), None), wrap=lambda c: ctx.wrap_socket(c, server_side=True))


r = run(tls_server(200), tls=True)
ok(not r["problems"] and not r["warnings"] and "expires in" in r["detail"], f"TLS port: handshake and expiry read ({r['detail']})")
r = run(tls_server(5), tls=True)
ok(not r["problems"] and any("expires in" in w for w in r["warnings"]), f"TLS certificate expiring soon is warned ({r['warnings']})")

# ---- address parsing ----------------------------------------------------------------------------------------------
import heartbeat   # noqa: E402

ok(heartbeat.normalise_target("10.0.0.5:22") == ("tcp", "tcp://10.0.0.5:22"), "10.0.0.5:22 is a server check")
ok(heartbeat.normalise_target("[2001:db8::1]:3389") == ("tcp", "tcp://[2001:db8::1]:3389"), "IPv6 server address")
ok(heartbeat.normalise_target("https://example.org:8443/x")[0] == "http", "a web address with a port stays a web check")
for bad, why in (("10.0.0.5:0", "port 0"), ("10.0.0.5:70000", "port too high"), ("bad_host!:22", "bad name"),
                 ("10.0.0.9:3306", "MySQL port")):
    try:
        heartbeat.normalise_target(bad)
        ok(False, f"refused: {why}")
    except ValueError:
        ok(True, f"refused: {why}")
try:
    heartbeat.read_settings({"url": "10.0.0.5:22", "every_minutes": 1})
    ok(False, "servers can't be checked every minute")
except ValueError:
    ok(True, "servers can't be checked every minute")

# ---- import parser -----------------------------------------------------------------------------------------------
import importer   # noqa: E402

xl = ("Name\tAddress\tPort\tGroup\tType\n"
      "Portal\thttps://portal.example.test/\t\tWeb\t\n"
      "Switch\t10.0.0.1\t22, 443\tCore\t\n"
      "Mail\tmail.example.test\t\tMail\tsmtp\n"
      "DB\t10.0.0.9\t3306\tDB\t\n"
      "DC\t10.0.0.2\t\tCore\t\n"
      "example.test\texample.test\t\t\tdomain\n"
      "App\tapp.example.test:8081\t\t\tweb\n")
items = importer.parse(xl, {"every_minutes": 1, "group_name": "Other"})
by = {(i["line"], i["url"]): i for i in items}
ok(by.get((2, "https://portal.example.test/"), {}).get("kind") == "web", "Excel paste: web row")
ok(by.get((3, "tcp://10.0.0.1:22"), {}).get("every_minutes") == 5 and (3, "tcp://10.0.0.1:443") in by,
   "Excel paste: one server check per port, every 5 min at most")
ok((4, "tcp://mail.example.test:25") in by, "a service word (smtp) supplies the port")
ok(any(i["line"] == 5 and i["status"] == "skipped" for i in items), "MySQL rows are skipped with a reason")
ok(any(i["line"] == 6 and i["status"] == "error" for i in items), "an IP without a port asks for one")
ok(by.get((7, "example.test"), {}).get("kind") == "domain", "type 'domain' goes to the Watchlist")
ok(by.get((8, "https://app.example.test:8081/"), {}).get("kind") == "web", "type web with a port in the address")
ok(by.get((7, "example.test"), {}).get("group_name") == "Other", "rows without a group get the default group")
csv_items = importer.parse("Intranet,intranet.example.test\nFiles,10.1.1.5,445,Servers\n", {"every_minutes": 5})
ok([i["kind"] for i in csv_items] == ["web", "server"] and csv_items[1]["group_name"] == "Servers",
   "CSV without a header row")
ok(any(i["status"] == "duplicate" for i in importer.parse("A,https://x.example.test/\nB,https://x.example.test/\n",
                                                           {"every_minutes": 5})), "duplicates inside a list are caught")
ok(importer.parse("=cmd|' /C calc'!A0,10.0.0.1,22\n", {"every_minutes": 5})[0]["name"].startswith("="),
   "names are stored as text (CSV export neutralises formulas)")

# ---- import API, groups, edit rule ---------------------------------------------------------------------------------
import app as webapp   # noqa: E402
import store           # noqa: E402

cl = webapp.app.test_client()
H = {"Host": "localhost:8098", "Origin": "http://localhost:8098"}
res = cl.post("/api/monitors/import", json={"text": xl, "every_minutes": 5, "fail_after": 2, "apply": False}, headers=H)
ok(res.status_code == 200 and not store.monitor_urls(), "preview saves nothing")
res = cl.post("/api/monitors/import", json={"text": xl, "every_minutes": 5, "fail_after": 2, "apply": True}, headers=H)
d = res.get_json()
mons = store.list_monitors()
ok(res.status_code == 200 and d["created"] == len([i for i in d["items"] if i["status"] == "added"]) and len(mons) >= 5,
   f"apply adds the ready rows ({d['created']} added)")
ok(any(m["kind"] == "tcp" and m["group_name"] == "Core" for m in mons), "server monitors keep their group")
ok("example.test" in store.watch_domains(), "domain rows are on the Watchlist")
res = cl.post("/api/monitors/import", json={"text": xl, "every_minutes": 5, "fail_after": 2, "apply": True}, headers=H)
ok(res.get_json()["created"] == 0, "importing the same list again adds nothing")
res = cl.post("/api/monitors/import", json={"text": xl, "apply": True}, headers={"Host": "localhost:8098", "Origin": "http://evil.test"})
ok(res.status_code == 403, "a cross-site import is refused")
opts = cl.get("/api/monitors", headers=H).get_json()["options"]
ok("Core" in opts["groups"] and opts["server_min_every"] == 5, "groups are offered for the Group field")
tcp = next(m for m in mons if m["kind"] == "tcp")
res = cl.patch(f"/api/monitors/{tcp['id']}", json={"every_minutes": 1}, headers=H)
ok(res.status_code == 400, "editing a server check to every minute is refused")
res = cl.patch(f"/api/monitors/{tcp['id']}", json={"group_name": "Core servers"}, headers=H)
ok(res.status_code == 200 and store.get_monitor(tcp["id"])["group_name"] == "Core servers", "group can be changed")

# a MySQL server found by a check is paused with the reason; no alert
heartbeat._send = lambda *a: FAILS.append("alert sent for a MySQL pause") or {}
heartbeat.check = lambda m: {"status": None, "ms": 3, "bytes": 0, "final_url": None, "problems": ["Not checked again"],
                             "warnings": [], "warn_codes": [], "slow": False, "cache": None, "pause": "MySQL reason"}
heartbeat.process(store.get_monitor(tcp["id"]))
m = store.get_monitor(tcp["id"])
ok(not m["enabled"] and m["paused_at"] and m["warnings"] == ["MySQL reason"], "a MySQL find pauses the monitor and says why")

print(f"\n{'ALL PASSED' if not FAILS else str(len(FAILS)) + ' FAILED'}")
sys.exit(1 if FAILS else 0)
