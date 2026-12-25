"""Read-only TLS probes beyond what Python's ssl module can offer.

- cipher_categories(): which weak cipher families a server still accepts. Sends a plain TLS 1.2 ClientHello that
  offers only one family and reads the ServerHello (or the refusal). No handshake is completed and no data is sent.
  Raw hellos are used because this OpenSSL build can't offer RC4 or 3DES at all.
- post_quantum(): does the server agree to the hybrid X25519MLKEM768 key exchange (FIPS 203 ML-KEM)? Uses the
  openssl 3.5 command-line client, which supports it.
"""
import os
import re
import shutil
import socket
import struct
import subprocess
import time

TIMEOUT = 6
DEADLINE = 8   # seconds for one whole probe, however slowly the server sends (SC run-4 finding 2)

# IANA cipher suite codes for TLS 1.2 and earlier, grouped by why they're weak
FAMILIES = {
    "null_export_anon": [0x0001, 0x0002, 0x003B, 0x0003, 0x0006, 0x0008, 0x000B, 0x000E, 0x0011, 0x0014, 0x0017,
                         0x0018, 0x0019, 0x001A, 0x001B, 0x0034, 0x003A, 0x006C, 0x006D, 0x00A6, 0x00A7,
                         0xC001, 0xC006, 0xC00B, 0xC010, 0xC015, 0xC016, 0xC017, 0xC018, 0xC019],
    "rc4": [0x0004, 0x0005, 0x0018, 0xC002, 0xC007, 0xC00C, 0xC011, 0xC016],
    "3des": [0x000A, 0x000D, 0x0010, 0x0013, 0x0016, 0xC003, 0xC008, 0xC00D, 0xC012, 0xC017],
    "no_fs": [0x002F, 0x0035, 0x003C, 0x003D, 0x009C, 0x009D, 0x0041, 0x0084, 0x00BA, 0x00C0, 0xC09C, 0xC09D,
              0xC0A0, 0xC0A1],                                   # static RSA key exchange: no forward secrecy
    "cbc": [0xC009, 0xC00A, 0xC013, 0xC014, 0xC023, 0xC024, 0xC027, 0xC028, 0x0033, 0x0039, 0x0067, 0x006B,
            0x0045, 0x0088, 0x00BE, 0x00C4],                     # forward secret, but CBC mode (not AEAD)
}


def _ext(kind, data):
    return struct.pack("!HH", kind, len(data)) + data


def _client_hello(sni, codes):
    suites = b"".join(struct.pack("!H", c) for c in codes) + b"\x00\xff"   # + renegotiation SCSV
    exts = b""
    if sni:
        name = sni.encode("idna")
        exts += _ext(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name)
    groups = struct.pack("!6H", 0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101)   # x25519, P-256/384/521, ffdhe
    exts += _ext(10, struct.pack("!H", len(groups)) + groups)
    exts += _ext(11, b"\x01\x00")                                                    # uncompressed points
    sigs = struct.pack("!10H", 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201)
    exts += _ext(13, struct.pack("!H", len(sigs)) + sigs)
    exts += _ext(0xFF01, b"\x00")
    body = (b"\x03\x03" + os.urandom(32) + b"\x00" + struct.pack("!H", len(suites)) + suites + b"\x01\x00"
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _recv(sock, n, deadline):
    """Read n bytes, giving up when the monotonic deadline passes (a server dripping bytes can't hold the probe)."""
    buf = b""
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("probe deadline passed")
        sock.settimeout(min(TIMEOUT, left))
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def accepts(ip, port, sni, codes):
    """True if the server picks one of these suites, False if it refuses, None if it couldn't be tested."""
    deadline = time.monotonic() + DEADLINE
    try:
        with socket.create_connection((ip, port), timeout=TIMEOUT) as s:
            s.sendall(_client_hello(sni, codes))
            head = _recv(s, 5, deadline)
            if len(head) < 5:
                return False                       # closed the connection: refused
            ctype, _, length = struct.unpack("!BHH", head)
            if ctype == 0x15:
                return False                       # alert: handshake_failure / insufficient_security
            if ctype != 0x16:
                return None
            rec = _recv(s, min(length, 16384), deadline)
            if len(rec) < 39 or rec[0] != 0x02:
                return None
            sid_len = rec[38]
            off = 39 + sid_len
            if len(rec) < off + 2:
                return None
            return struct.unpack("!H", rec[off:off + 2])[0] in codes
    except (OSError, ValueError):
        return None


def cipher_categories(ip, port, sni):
    """{family: True/False/None} for every weak family."""
    return {fam: accepts(ip, port, sni, codes) for fam, codes in FAMILIES.items()}


OPENSSL = shutil.which("openssl")
PQ_GROUP = "X25519MLKEM768"


def post_quantum(ip, port, sni):
    """'yes' if the server agrees to X25519MLKEM768, 'no' if it picks a classical group, None if not testable."""
    if not OPENSSL:
        return None
    host = f"[{ip}]" if ":" in ip else ip
    cmd = [OPENSSL, "s_client", "-connect", f"{host}:{port}", "-tls1_3", "-groups", f"{PQ_GROUP}:X25519:P-256"]
    if sni:
        cmd += ["-servername", sni]
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT + 2,
                           text=True, errors="replace")
        out = p.stdout + p.stderr
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
    if m and m.group(1) != "<NULL>":
        return "yes" if m.group(1).upper() == PQ_GROUP.upper() else "no"
    # connected, but a TLS 1.3-only hello (with classical groups too) was refused: the server has no TLS 1.3
    return "no_tls13" if "CONNECTED(" in out else None
