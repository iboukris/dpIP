"""Shared constants and client helpers for the integration tests.

Everything talks to dpip_app over the TAP interface set up by run.sh.
Clients are plain sockets in this process: the test namespace is the
network namespace, so no subprocess hops are needed.
"""

import array
import os
import socket
import struct
import subprocess
import sys
import threading

# dpip_app side: an untagged netif and a VLAN 100 sub-interface
DPIP_V4 = "10.123.0.1"
DPIP_V6 = "fc00:1::1"
DPIP_VLAN_V4 = "10.123.100.1"
DPIP_VLAN_V6 = "fc00:100::1"
# kernel side (two addresses per family so tests can pick a source)
CLIENT1_V4, CLIENT2_V4 = "10.123.0.2", "10.123.0.3"
CLIENT1_V6, CLIENT2_V6 = "fc00:1::2", "fc00:1::3"
CLIENT_VLAN_V4, CLIENT_VLAN_V6 = "10.123.100.2", "fc00:100::2"
HOSTS = {"v4": DPIP_V4, "v6": DPIP_V6, "vlan4": DPIP_VLAN_V4, "vlan6": DPIP_VLAN_V6}
# (client, dpip) address pairs on the same link
PAIRS = {
    "v4": (CLIENT1_V4, DPIP_V4), "v4-client2": (CLIENT2_V4, DPIP_V4),
    "v6": (CLIENT1_V6, DPIP_V6), "v6-client2": (CLIENT2_V6, DPIP_V6),
    "vlan4": (CLIENT_VLAN_V4, DPIP_VLAN_V4), "vlan6": (CLIENT_VLAN_V6, DPIP_VLAN_V6),
}

HTTP_PORT = 80
HTTP_CONTENT_LEN = 32 * 1024 * 1024
ECHO_PORT = 6060
TCP_PROXY_PORT = 6767
UDP_PROXY_PORT = 6868
BACKEND_ADDR = "10.123.0.3"
BACKEND_PORT = 7070
RAW_ECHO_PROTO = 253
TAP = "dpip0"
TEMP = os.environ.get("TESTDIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "temp"))


def max_datagram(host):
    """Largest UDP payload that gets through: DPDK reassembles at most 8
    fragments of a 1500-byte MTU (1480 bytes of data each for IPv4, 1448
    for IPv6)."""
    return 8 * (1448 if ":" in host else 1480) - 8

K, M = 1024, 1024 * 1024


def family(host):
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def run(args, timeout=30, check=True):
    """Run a command, returning CompletedProcess; raises on failure if check."""
    return subprocess.run(args, capture_output=True, text=True,
                          timeout=timeout, check=check)


def ping(src, dst, size=56, count=3):
    fam = "-6" if ":" in dst else "-4"
    r = run(["ping", fam, "-I", src, "-c", str(count), "-i", "0.2", "-w", "10",
             "-s", str(size), dst], timeout=20, check=False)
    assert f"{count} received" in r.stdout, f"ping {src} -> {dst}:\n{r.stdout}"


# ---- TCP / UDP / HTTP clients ---------------------------------------------

def tcp_roundtrip(host, port, data, timeout=60, chunk=65536, serial=False):
    """Send data, half-close, read until EOF.  Returns the bytes read.

    By default sending runs in a thread so a server that echoes while we
    are still sending cannot deadlock us on a full socket buffer.  With
    serial=True the whole payload is sent before reading: our receive
    window closes, which exercises the server's zero-window handling.
    """
    s = socket.socket(family(host), socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect((host, port))
    err = []

    def sender():
        try:
            s.sendall(data)
            s.shutdown(socket.SHUT_WR)
        except OSError as e:
            err.append(e)

    t = threading.Thread(target=sender, daemon=True)
    if serial:
        t.run()
    else:
        t.start()
    out = bytearray()
    while True:
        c = s.recv(chunk)
        if not c:
            break
        out += c
    if not serial:
        t.join(timeout)
    s.close()
    if err:
        raise err[0]
    return bytes(out)


def tcp_echo(host, data, timeout=60, serial=False):
    """Round trip through dpip's TCP echo server and verify the echo."""
    got = tcp_roundtrip(host, ECHO_PORT, data, timeout, serial=serial)
    assert got == data, f"echo mismatch: sent {len(data)} got {len(got)}"


def tcp_proxy(host, data, timeout=60):
    """Round trip through the TCP proxy to the backend echo and back."""
    got = tcp_roundtrip(host, TCP_PROXY_PORT, data, timeout)
    assert got == data, f"proxy mismatch: sent {len(data)} got {len(got)}"


def udp_roundtrip(host, port, data, timeout=5):
    s = socket.socket(family(host), socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.sendto(data, (host, port))
    got, _ = s.recvfrom(65535)
    s.close()
    return got


def http_get(host, path="/", rng=None, timeout=120):
    """Minimal HTTP/1.1 GET; returns (status_line, headers, body)."""
    s = http_connect(host, timeout)
    try:
        return http_request(s, path, rng)
    finally:
        s.close()


def http_body(first=0, length=None):
    """What the HTTP server serves from byte offset first: its body is a
    sequence of 8-byte little-endian block numbers, so that a byte delivered
    out of place shows."""
    if length is None:
        length = HTTP_CONTENT_LEN - first
    blocks = array.array("Q", range(first // 8, (first + length + 7) // 8))
    if sys.byteorder == "big":
        blocks.byteswap()
    return blocks.tobytes()[first % 8:first % 8 + length]


def http_connect(host, timeout=120):
    s = socket.socket(family(host), socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect((host, HTTP_PORT))
    return s


def tcp_info(s):
    """dpip's tcp_get_info() for the connection s is (GET /tcpinfo):
    a dict of name -> int, the algorithm's name under "cc"."""
    status, _, body = http_request(s, "/tcpinfo")
    assert status.startswith("HTTP/1.1 200"), status
    info = {}
    for line in body.decode().splitlines():
        k, _, v = line.partition(" ")
        info[k] = v if k == "cc" else int(v)
    return info


def http_request(s, path="/", rng=None):
    """One GET on a connected socket, kept alive: (status_line, headers, body)."""
    req = f"GET {path} HTTP/1.1\r\nHost: dpip\r\n"
    if rng:
        req += f"Range: bytes={rng}\r\n"
    req += "\r\n"
    s.sendall(req.encode())
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        c = s.recv(4096)
        if not c:
            break
        buf += c
    head, _, body = bytes(buf).partition(b"\r\n\r\n")
    lines = head.decode(errors="replace").split("\r\n")
    status, headers = lines[0], {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    want = int(headers.get("content-length", 0))
    body = bytearray(body)
    while len(body) < want:
        c = s.recv(65536)
        if not c:
            break
        body += c
    return status, headers, bytes(body)


def curl(host, path="/", rng="0-0", interface=None, timeout=60):
    """GET via curl (a real-world client); returns the HTTP status code."""
    url = f"http://{host}{path}" if ":" not in host else f"http://[{host}]{path}"
    cmd = ["curl", "-s", "-m", str(timeout), "-r", rng, "-o", "/dev/null",
           "-w", "%{http_code}"]
    if interface:
        cmd += ["--interface", interface]
    cmd.append(url)
    return run(cmd, timeout=timeout + 5).stdout.strip()


# ---- raw packets ------------------------------------------------------------

def ip_checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff


def ipv4_packet(proto, payload, src=CLIENT1_V4, dst=DPIP_V4, ttl=64, df=False, ident=1):
    flags = 0x4000 if df else 0
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, flags, ttl,
                      proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return hdr[:10] + struct.pack("!H", ip_checksum(hdr)) + hdr[12:] + payload


def l4_checksum(proto, payload, src, dst):
    """payload with the checksum field of its TCP, UDP, ICMP or ICMPv6
    header set right (and UDP's length), whatever else it holds: garbage
    then gets past the checksum to the parsers.  Unchanged when too short
    to have the field."""
    off = {6: 16, 17: 6, 1: 2, 58: 2}.get(proto)
    if off is None or len(payload) < off + 2:
        return payload
    if proto == 17:
        payload = payload[:4] + struct.pack("!H", len(payload)) + payload[6:]
    body = payload[:off] + b"\0\0" + payload[off + 2:]
    if proto == 1:
        pseudo = b""
    elif ":" in src:
        pseudo = (socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
                  + struct.pack("!IxxxB", len(body), proto))
    else:
        pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!xBH", proto, len(body))
    ck = ip_checksum(pseudo + body)
    if proto == 17 and ck == 0:
        ck = 0xffff
    return body[:off] + struct.pack("!H", ck) + body[off + 2:]


def ipv4_fragment(proto, chunk, offset, more, ident, src=CLIENT1_V4, dst=DPIP_V4):
    """One IPv4 fragment carrying chunk at byte offset (a multiple of 8)."""
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(chunk), ident,
                      (0x2000 if more else 0) | (offset // 8), 64, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    return hdr[:10] + struct.pack("!H", ip_checksum(hdr)) + hdr[12:] + chunk


def ipv4_fragments(packet, mtu=1500):
    """Cut an IPv4 packet (no options) into fragments that fit the MTU."""
    hdr, payload = packet[:20], packet[20:]
    step = (mtu - 20) // 8 * 8
    out = []
    for off in range(0, len(payload), step):
        chunk = payload[off:off + step]
        more = off + step < len(payload)
        flags = (0x2000 if more else 0) | (off // 8)
        h = hdr[:2] + struct.pack("!H", 20 + len(chunk)) + hdr[4:6] + struct.pack("!H", flags) + hdr[8:10] + b"\0\0" + hdr[12:]
        out.append(h[:10] + struct.pack("!H", ip_checksum(h)) + h[12:] + chunk)
    return out


def ipv6_packet(nexthdr, payload, src=CLIENT1_V6, dst=DPIP_V6, hops=64):
    return struct.pack("!IHBB16s16s", 0x60000000, len(payload), nexthdr, hops,
                       socket.inet_pton(socket.AF_INET6, src),
                       socket.inet_pton(socket.AF_INET6, dst)) + payload


def udp_datagram(sport, dport, payload, src=None, dst=None):
    """UDP header + payload.  With src/dst the checksum is computed (required
    for IPv6); otherwise it is left at 0 (allowed for IPv4)."""
    ulen = 8 + len(payload)
    udp = struct.pack("!HHHH", sport, dport, ulen, 0) + payload
    if src is None:
        return udp
    if ":" in src:
        pseudo = (socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
                  + struct.pack("!IxxxB", ulen, 17))
    else:
        pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!xBH", 17, ulen)
    ck = ip_checksum(pseudo + udp) or 0xffff
    return udp[:6] + struct.pack("!H", ck) + udp[8:]


def tcp_segment(sport, dport, seq, flags, src, dst, ack=0, window=65535, payload=b""):
    """TCP header + payload with a valid checksum (IPv4 pseudo header)."""
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, window, 0, 0) + payload
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!xBH", 6, len(tcp))
    ck = ip_checksum(pseudo + tcp)
    return tcp[:16] + struct.pack("!H", ck) + tcp[18:]


def icmp_echo(payload=b"x" * 56, ident=0x1234, seq=1):
    """ICMPv4 echo request."""
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    ck = ip_checksum(hdr + payload)
    return hdr[:2] + struct.pack("!H", ck) + hdr[4:] + payload


def send_raw(packet):
    """Hand an IPv4/IPv6 packet (header included) to the kernel for delivery."""
    v6 = packet[0] >> 4 == 6
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    if not v6:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    dst = socket.inet_ntop(socket.AF_INET6, packet[24:40]) if v6 else socket.inet_ntoa(packet[16:20])
    s.sendto(packet, (dst, 0))
    s.close()


_dpip_mac = None


def dpip_mac():
    """dpip's MAC, as resolved by the kernel (once per process)."""
    global _dpip_mac
    if _dpip_mac is None:
        ping(CLIENT1_V4, DPIP_V4, count=1)
        out = run(["ip", "neigh", "show", DPIP_V4, "dev", TAP]).stdout
        _dpip_mac = bytes.fromhex(out.split("lladdr")[1].split()[0].replace(":", ""))
    return _dpip_mac


def send_frame(packet, vlan=None):
    """Put an IPv4/IPv6 packet on the TAP in an Ethernet frame to dpip's MAC,
    bypassing the kernel's routing (any source address goes)."""
    ethertype = 0x86dd if packet[0] >> 4 == 6 else 0x0800
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    raw.bind((TAP, 0))
    me = raw.getsockname()[4]
    hdr = dpip_mac() + me
    if vlan is not None:
        hdr += struct.pack("!HH", 0x8100, vlan)
    raw.send(hdr + struct.pack("!H", ethertype) + packet)
    raw.close()


def raw_roundtrip(proto, payload, src=CLIENT1_V4, dst=DPIP_V4, timeout=5):
    """Send an IPv4 packet with the given protocol; return the reply payload.
    The kernel builds the header (and fragments if needed; it refuses to
    fragment IP_HDRINCL packets)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto)
    s.bind((src, 0))
    s.settimeout(timeout)
    s.sendto(payload, (dst, 0))
    while True:
        pkt = s.recv(65535)
        ihl = (pkt[0] & 0x0f) * 4
        if socket.inet_ntoa(pkt[12:16]) == dst:   # skip our own transmit
            s.close()
            return pkt[ihl:]


def app_alive():
    pid = os.environ.get("DPIP_APP_PID")
    return pid is not None and os.path.exists(f"/proc/{pid}")
