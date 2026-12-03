"""Garbage in, service out: malformed and random packets must be dropped
without taking the stack down."""

import os
import random
import socket
import struct
import time

import pytest

import dpip


@pytest.mark.parametrize("proto", [6, 17, 1, 58, 253, 99], ids=["tcp", "udp", "icmp", "icmpv6", "raw", "unknown"])
def test_random_ipv4_payloads(proto):
    """Random bytes as each protocol's payload: as they are (the checksum
    stops nearly all of them), and with the checksum made right so that
    the protocol's parser gets them."""
    rng = random.Random(proto)
    for _ in range(200):
        payload = rng.randbytes(rng.randint(0, 120))
        dpip.send_raw(dpip.ipv4_packet(proto, payload))
        dpip.send_raw(dpip.ipv4_packet(proto, dpip.l4_checksum(proto, payload, dpip.CLIENT1_V4, dpip.DPIP_V4)))
    dpip.tcp_echo(dpip.DPIP_V4, b"still serving")


@pytest.mark.parametrize("nexthdr", [6, 17, 58, 0, 44, 60], ids=["tcp", "udp", "icmpv6", "hbh", "frag", "dstopts"])
def test_random_ipv6_payloads(nexthdr):
    """As above over IPv6; the checksummed copy with hop limit 255, which
    neighbour discovery insists on."""
    rng = random.Random(nexthdr)
    for _ in range(200):
        payload = rng.randbytes(rng.randint(0, 120))
        dpip.send_raw(dpip.ipv6_packet(nexthdr, payload))
        dpip.send_raw(dpip.ipv6_packet(nexthdr, dpip.l4_checksum(nexthdr, payload, dpip.CLIENT1_V6, dpip.DPIP_V6),
                                       hops=255))
    dpip.tcp_echo(dpip.DPIP_V6, b"still serving")


@pytest.mark.parametrize("client,host", [dpip.PAIRS["v4"], dpip.PAIRS["v6"]], ids=["v4", "v6"])
def test_tcp_segments_to_live_ports(client, host):
    """TCP headers with random flags, options and lengths aimed at the
    listening ports, correctly summed: tcp_input parses every one."""
    rng = random.Random(42)
    for _ in range(300):
        port = rng.choice([dpip.ECHO_PORT, dpip.HTTP_PORT, dpip.TCP_PROXY_PORT])
        doff = rng.choice([5, 5, 6, 8, 10, 15, rng.randint(0, 15)])
        tcp = struct.pack("!HHIIBBHHH", rng.randint(1024, 65535), port,
                          rng.getrandbits(32), rng.getrandbits(32), doff << 4,
                          rng.getrandbits(8), rng.randint(0, 65535), 0, 0)
        tcp = dpip.l4_checksum(6, tcp + rng.randbytes(rng.randint(0, 80)), client, host)
        dpip.send_raw(dpip.ipv6_packet(6, tcp) if ":" in host else dpip.ipv4_packet(6, tcp))
    dpip.tcp_echo(host, b"still serving")


def test_truncated_headers():
    """Every length from nothing to a whole header, summed right where
    the checksum field fits."""
    rng = random.Random(1)
    for proto in (6, 17, 1):
        for n in range(0, 20):
            payload = dpip.l4_checksum(proto, rng.randbytes(n), dpip.CLIENT1_V4, dpip.DPIP_V4)
            dpip.send_raw(dpip.ipv4_packet(proto, payload))
    for nexthdr in (6, 17, 58):
        for n in range(0, 20):
            payload = dpip.l4_checksum(nexthdr, rng.randbytes(n), dpip.CLIENT1_V6, dpip.DPIP_V6)
            dpip.send_raw(dpip.ipv6_packet(nexthdr, payload, hops=255))
    dpip.tcp_echo(dpip.DPIP_V4, b"still serving")
    dpip.tcp_echo(dpip.DPIP_V6, b"still serving")


def test_udp_burst(udp_backend):
    """Thousands of datagrams at once: the proxy may drop some, but must
    neither wedge nor leak (the runner checks the pool at shutdown)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setblocking(False)
    for _ in range(5000):
        try:
            s.sendto(b"b" * 1400, (dpip.DPIP_V4, dpip.UDP_PROXY_PORT))
        except BlockingIOError:
            pass
    time.sleep(0.5)
    while True:
        try:
            s.recvfrom(2048)
        except BlockingIOError:
            break
    s.close()
    assert dpip.udp_roundtrip(dpip.DPIP_V4, dpip.UDP_PROXY_PORT, b"after burst") == b"after burst"


def test_syn_flood():
    """4000 SYNs from unreachable (spoofed) sources.  A half-open connection
    takes two control blocks (its pcb and the SYN|ACK), so they ask for
    about twice the 4096 the runner gives dpip_app (DPIP_MAX_PCBS): the
    oldest half-open connections are recycled, service continues without
    waiting for them to time out, and every control block is freed at
    shutdown."""
    rng = random.Random(3)
    mac = dpip.dpip_mac()
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    raw.bind((dpip.TAP, 0))
    me = raw.getsockname()[4]
    for i in range(4000):
        src = f"10.200.{(i >> 8) & 0xff}.{i & 0xff}"
        syn = dpip.tcp_segment(rng.randint(1024, 65535), dpip.ECHO_PORT, rng.getrandbits(32),
                               0x02, src, dpip.DPIP_V4)
        raw.send(mac + me + b"\x08\x00" + dpip.ipv4_packet(6, syn, src=src, dst=dpip.DPIP_V4))
    raw.close()
    t0 = time.monotonic()
    dpip.tcp_echo(dpip.DPIP_V4, b"still serving")
    assert dpip.curl(dpip.DPIP_V4, "/", rng="0-0") == "206"
    assert time.monotonic() - t0 < 10, "service resumed only after half-open timeouts"
    # the budget was really exhausted: half-open connections got recycled
    with open(os.path.join(dpip.TEMP, "dpip_app.log"), errors="replace") as f:
        assert "tcp_recycle_half_open: killing" in f.read()


def test_bad_ip_checksum_dropped(udp_backend):
    """A datagram whose IP header checksum is wrong is discarded; the same
    datagram with a good one gets through (RFC 1122 3.2.1.2)."""
    lst = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    lst.bind((dpip.CLIENT1_V4, 9996))
    lst.settimeout(2)
    good = dpip.ipv4_packet(17, dpip.udp_datagram(9996, dpip.UDP_PROXY_PORT, b"checked"))
    bad = good[:10] + bytes([good[10] ^ 0x55]) + good[11:]
    dpip.send_frame(bad)
    with pytest.raises(socket.timeout):
        lst.recvfrom(2048)
    dpip.send_frame(good)
    assert lst.recvfrom(2048)[0] == b"checked"
    lst.close()


def test_directed_broadcast(udp_backend):
    """A datagram to the subnet's broadcast address reaches the proxy."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind((dpip.CLIENT1_V4, 0))
    s.settimeout(3)
    s.sendto(b"everyone", ("10.123.0.255", dpip.UDP_PROXY_PORT))
    assert s.recvfrom(2048)[0] == b"everyone"
    s.close()


def test_fragment_garbage():
    """Never-completed, overlapping and oversized fragments, then a
    datagram that does reassemble."""
    rng = random.Random(7)
    for i in range(100):
        pkt = dpip.ipv4_packet(17, rng.randbytes(rng.randint(0, 3000)), ident=i)
        frags = dpip.ipv4_fragments(pkt)
        rng.shuffle(frags)
        for f in frags[: rng.randint(0, len(frags))]:   # usually incomplete
            dpip.send_raw(f)
    for i in range(100, 150):
        # pieces that overlap, repeat and disagree about where the end is
        for _ in range(rng.randint(2, 6)):
            dpip.send_frame(dpip.ipv4_fragment(17, rng.randbytes(8 * rng.randint(1, 100)),
                                               8 * rng.randint(0, 60), rng.random() < 0.7, i))
    for i in range(150, 170):
        # ends past what an IPv4 datagram can hold (65535 bytes)
        dpip.send_frame(dpip.ipv4_fragment(17, rng.randbytes(64), 0, True, i))
        dpip.send_frame(dpip.ipv4_fragment(17, rng.randbytes(1400), 65528, False, i))
    dpip.tcp_echo(dpip.DPIP_V4, b"still serving")
    dpip.ping(dpip.CLIENT1_V4, dpip.DPIP_V4, size=3000)
