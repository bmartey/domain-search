"""Server checks for the Heartbeat: is a service answering on host:port?

Read-only and polite. Each check opens one TCP connection and, for services that greet first, reads the greeting
and says goodbye the way that protocol expects (QUIT, LOGOUT, an SSH identification), so the server logs a normal
disconnect rather than an error. Nothing signs in and no credentials exist in this app.

MySQL and MariaDB are never checked repeatedly: they count every connection that closes before signing in and block
the checking address after max_connect_errors (default 100), which would lock this PC, or everyone sharing its
public address, out of that database. When a check finds one, the monitor is paused with an explanation.
"""
import ipaddress
import re
import socket
import ssl
import time
from datetime import datetime, timezone

from cryptography import x509

CONNECT_TIMEOUT = 10
READ_TIMEOUT = 5
DEADLINE = 30            # seconds for the whole check
CERT_WARN_DAYS = 14
MIN_EVERY_MINUTES = 5    # lockout tools (fail2ban: 5 failures in 10 min by default) never see more than 2 a window
IDENT = b"SSH-2.0-DomainSearch_Heartbeat\r\n"

# Ports whose protocol starts with TLS: the check completes a TLS handshake and reads the certificate's expiry
TLS_PORTS = {443, 465, 563, 636, 853, 990, 992, 993, 995, 2376, 3269, 5986, 8443, 9443}
# Never port-check these: see the module docstring
BLOCKING_PORTS = {3306, 3307, 33060, 33062}
SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 88: "Kerberos", 110: "POP3",
    135: "RPC", 139: "NetBIOS", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP submission",
    636: "LDAPS", 853: "DNS over TLS", 993: "IMAPS", 995: "POP3S", 1433: "SQL Server", 1521: "Oracle",
    2049: "NFS", 2375: "Docker API (no TLS)", 2376: "Docker API (TLS)", 3268: "Global Catalog", 3269: "Global Catalog (TLS)",
    3389: "Remote Desktop", 5432: "PostgreSQL", 5672: "AMQP", 5900: "VNC", 5985: "WinRM", 5986: "WinRM (TLS)",
    6379: "Redis", 6443: "Kubernetes API", 8080: "HTTP", 8443: "HTTPS", 9200: "Elasticsearch",
    9443: "HTTPS", 11211: "Memcached", 27017: "MongoDB", 3306: "MySQL / MariaDB",
}
# Services that should not be reachable from outside a trusted network, whoever runs them
EXPOSED_WARN = {
    2375: "Port 2375 is the Docker API without encryption or sign-in: anyone who can reach it controls the host",
    23: "Telnet sends passwords in clear text",
    11211: "Memcached is reachable; it has no sign-in by default",
}
# Service words people put in a list, with the port to check when none is given
SERVICE_PORTS = {
    "ssh": 22, "sftp": 22, "rdp": 3389, "remote desktop": 3389, "smtp": 25, "mail": 25, "smtps": 465, "submission": 587,
    "imap": 143, "imaps": 993, "pop3": 110, "pop": 110, "pop3s": 995, "ftp": 21, "ftps": 990, "telnet": 23,
    "dns": 53, "ldap": 389, "ldaps": 636, "smb": 445, "kerberos": 88, "postgres": 5432, "postgresql": 5432,
    "mssql": 1433, "sql server": 1433, "sqlserver": 1433, "oracle": 1521, "redis": 6379, "mongodb": 27017,
    "mongo": 27017, "docker": 2376, "winrm": 5985, "vnc": 5900, "elasticsearch": 9200, "kubernetes": 6443,
    "mysql": 3306, "mariadb": 3306, "nfs": 2049,
}

# Services that greet first (or, for PostgreSQL, answer one harmless request): the check speaks just enough of them
PROTOCOLS = {22: "ssh", 25: "smtp", 587: "smtp", 2525: "smtp", 21: "ftp", 110: "pop3", 143: "imap", 5432: "postgres"}

HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\.?$", re.I)


def blocking_reason(port):
    return ("MySQL and MariaDB block a computer after 100 connections that close without signing in "
            "(max_connect_errors), so repeated port checks would lock this PC, or everyone sharing its public "
            "address, out of the database. Monitor this server through another of its services, or ask the "
            "database administrator for a monitoring account.") if port in BLOCKING_PORTS else None


def parse_target(raw):
    """'host:port', '[v6]:port' or 'tcp://host:port' -> (host, port). Raises ValueError."""
    s = str(raw or "").strip()
    s = re.sub(r"(?i)^tcp://", "", s[:300]).rstrip("/")   # a host name is at most 253 characters
    m = re.fullmatch(r"\[([0-9a-f:.]{2,45})\]:(\d{1,5})", s, re.I) or re.fullmatch(r"([^\s:/\[\]]{1,253}):(\d{1,5})", s)
    if not m:
        raise ValueError("Enter the server as name:port or IP:port, for example 10.0.0.5:22 or mail.example.org:25.")
    host, port = m[1].lower().rstrip("."), int(m[2])
    if not 0 < port < 65536:
        raise ValueError("The port must be between 1 and 65535.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not HOST_RE.match(host) or host.replace(".", "").isdigit():
            raise ValueError(f"'{host}' isn't a valid server name or IP address.")
    return host, port


def target_url(host, port):
    return f"tcp://[{host}]:{port}" if ":" in host else f"tcp://{host}:{port}"


def service_name(port):
    return SERVICE_NAMES.get(port, f"Port {port}")


class _Deadline:
    def __init__(self):
        self.end = time.monotonic() + DEADLINE

    def left(self, cap):
        left = self.end - time.monotonic()
        if left <= 0:
            raise TimeoutError
        return min(cap, left)


def _read(sock, dl, until=b"\n", limit=4096):
    """Read until `until` appears or `limit` bytes, within the deadline."""
    buf = b""
    while (until is None or until not in buf) and len(buf) < limit:
        sock.settimeout(dl.left(READ_TIMEOUT))
        chunk = sock.recv(limit - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _line(b):
    return re.sub(r"[\x00-\x1f\x7f]+", " ", b.decode("utf-8", "replace")).strip()[:120]


def _say(sock, data):
    try:
        sock.sendall(data)
    except OSError:
        pass


def _greeting(sock, port, dl):
    """Talk just enough of the protocol to know the service is healthy. Returns (detail, problem, warning, pause)."""
    proto = PROTOCOLS.get(port)
    if proto == "ssh":
        line = _line(_read(sock, dl))
        if not line.startswith("SSH-"):
            return line, "Port answered, but not with an SSH greeting", None, None
        _say(sock, IDENT)   # identify, then leave: logged as an ordinary closed connection
        return line, None, None, None
    if proto in ("smtp", "ftp"):
        line = _line(_read(sock, dl))
        _say(sock, b"QUIT\r\n")
        code = line[:3]
        if code == "220":
            return line, None, None, None
        if code in ("421", "554", "521"):
            return line, None, f"Answers but refuses service: {line[:80]}", None
        return line, "Port answered, but not with a mail/FTP greeting", None, None
    if proto == "pop3":
        line = _line(_read(sock, dl))
        _say(sock, b"QUIT\r\n")
        return (line, None, None, None) if line.startswith("+OK") else (line, "Port answered, but not with a POP3 greeting", None, None)
    if proto == "imap":
        line = _line(_read(sock, dl))
        _say(sock, b"a1 LOGOUT\r\n")
        return (line, None, None, None) if line.startswith("* OK") or line.startswith("* PREAUTH") else (
            line, "Port answered, but not with an IMAP greeting", None, None)
    if proto == "postgres":
        _say(sock, b"\x00\x00\x00\x08\x04\xd2\x16\x2f")   # SSLRequest: PostgreSQL replies S or N; leaving now isn't logged
        r = _read(sock, dl, until=None, limit=1)
        if r in (b"S", b"N"):
            return "PostgreSQL" + (" (TLS available)" if r == b"S" else ""), None, None, None
        return "", "Port answered, but not like PostgreSQL", None, None
    return "", None, None, None


def _mysql_like(sock, dl):
    """Some services greet unasked. Peek briefly so a MySQL server on an unusual port is recognised and left alone."""
    try:
        sock.settimeout(dl.left(0.8))
        b = sock.recv(64)
    except (socket.timeout, TimeoutError):
        return False
    except OSError:
        return False
    return len(b) > 5 and b[3] == 0 and (b[4] == 0x0A or (b[4] == 0xFF and b"Host" in b))


def _tls(sock, host, port, dl):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    sock.settimeout(dl.left(READ_TIMEOUT))
    try:
        s = ctx.wrap_socket(sock, server_hostname=None if _is_ip(host) else host)
    except ssl.SSLError as e:
        if "CERTIFICATE_REQUIRED" in str(e).upper() or "HANDSHAKE_FAILURE" in str(e).upper():
            return "TLS (needs a client certificate)", None, None
        return "", None, f"TLS handshake failed ({type(e).__name__})"
    try:
        der = s.getpeercert(binary_form=True)
        detail = s.version() or "TLS"
        warn = None
        if der:
            end = x509.load_der_x509_certificate(der).not_valid_after_utc
            days = (end - datetime.now(timezone.utc)).days
            detail += f" · certificate {('expired ' + str(-days) + ' days ago') if days < 0 else f'expires in {days} days'}"
            if days < 0:
                warn = f"The certificate expired {-days} days ago"
            elif days <= CERT_WARN_DAYS:
                warn = f"The certificate expires in {days} days"
        return detail, None, warn
    finally:
        try:
            s.close()
        except OSError:
            pass


def _is_ip(h):
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def check(mon):
    """One check of mon['url'] (tcp://host:port). Same result shape as a web check; never raises for network problems."""
    host, port = parse_target(mon["url"])
    svc = service_name(port)
    res = {"status": None, "ms": None, "bytes": 0, "final_url": None, "problems": [], "warnings": [], "warn_codes": [],
           "slow": False, "cache": None, "kind": "tcp", "service": svc, "detail": ""}
    reason = blocking_reason(port)
    if reason:
        res["problems"].append("Not checked: MySQL / MariaDB port")
        res["pause"] = reason
        return res
    dl = _Deadline()
    t0 = time.monotonic()
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
        res["ms"] = int((time.monotonic() - t0) * 1000)
        if port in TLS_PORTS:
            detail, problem, warn = _tls(sock, host, port, dl)
            sock = None   # closed by _tls
        elif port in PROTOCOLS:
            detail, problem, warn, _ = _greeting(sock, port, dl)
        else:
            if _mysql_like(sock, dl):
                res["problems"].append("Not checked again: this is a MySQL / MariaDB server")
                res["pause"] = blocking_reason(3306)
                return res
            detail, problem, warn = "", None, None
        res["detail"] = detail
        if problem:
            res["problems"].append(problem)
        if warn:
            res["warnings"].append(warn)
            res["warn_codes"].append("tls:" + warn.split(" in ")[0])
    except TimeoutError:
        res["problems"].append(f"No complete answer within {DEADLINE} seconds" if res["ms"] is not None
                               else f"No answer within {CONNECT_TIMEOUT} seconds")
    except socket.timeout:
        res["problems"].append(f"No answer within {CONNECT_TIMEOUT} seconds" if res["ms"] is None
                               else "The service connected but didn't answer")
    except socket.gaierror:
        res["problems"].append("The name doesn't resolve in DNS")
    except ConnectionRefusedError:
        res["problems"].append("Connection refused: nothing is listening on this port")
    except OSError as e:
        msg = str(e).lower()
        res["problems"].append("Host unreachable" if "unreachable" in msg or "no route" in msg
                               else "Connection reset" if "reset" in msg else "Could not connect")
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    if res["ms"] is None:
        res["ms"] = int((time.monotonic() - t0) * 1000)
    if port in EXPOSED_WARN and not res["problems"]:
        res["warnings"].append(EXPOSED_WARN[port])
        res["warn_codes"].append(f"exposed:{port}")
    if not res["problems"] and res["ms"] > int(mon.get("max_ms") or 5000):
        res["slow"] = True
        res["warnings"].append(f"Slow: {res['ms']:,} ms to connect (limit {int(mon.get('max_ms') or 5000):,} ms)")
    return res
