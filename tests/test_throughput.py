"""Throughput over the TAP, recorded in every run for the record; the TAP
path copies each packet through the kernel and the numbers move with the
machine's load, so nothing fails on them unless a floor is asked for:
DPIP_MIN_MBPS (TCP streams) and DPIP_MAX_RTT_US (UDP proxy round trip)."""

import os
import time

import dpip

SIZE = 32 * dpip.M


def _target(kind):
    """None: record only."""
    override = {"tcp": "DPIP_MIN_MBPS", "rtt_us": "DPIP_MAX_RTT_US"}[kind]
    return float(os.environ[override]) if override in os.environ else None


def _record(line):
    """tests/temp/throughput.txt; conftest prints it at the end of the run."""
    with open(os.path.join(dpip.TEMP, "throughput.txt"), "a") as f:
        f.write(line + "\n")


def _report(what, nbytes, seconds):
    rate = nbytes / seconds / dpip.M
    _record(f"{what}: {rate:.0f} MB/s ({nbytes // dpip.M} MB in {seconds:.2f} s)")
    if _target("tcp") is not None:
        assert rate >= _target("tcp"), f"{what}: {rate:.1f} MB/s, floor {_target('tcp')}"


def test_echo_throughput(host):
    """32 MB each way through the echo server."""
    data = os.urandom(SIZE)
    t0 = time.monotonic()
    dpip.tcp_echo(host, data, timeout=120)
    _report(f"tcp echo {host}", 2 * SIZE, time.monotonic() - t0)


def test_http_throughput(host):
    """The 32 MB body, one direction."""
    t0 = time.monotonic()
    status, headers, body = dpip.http_get(host, "/close")
    dt = time.monotonic() - t0
    assert status.startswith("HTTP/1.1 200") and len(body) == dpip.HTTP_CONTENT_LEN
    _report(f"http get {host}", len(body), dt)


def test_udp_throughput(host, udp_backend):
    """1400-byte datagrams through the UDP proxy and back, one at a time."""
    import socket
    s = socket.socket(dpip.family(host), socket.SOCK_DGRAM)
    s.settimeout(5)
    payload = os.urandom(1400)
    n = 0
    t0 = time.monotonic()
    while time.monotonic() - t0 < 1.0:
        s.sendto(payload, (host, dpip.UDP_PROXY_PORT))
        s.recvfrom(2048)
        n += 1
    secs = time.monotonic() - t0
    s.close()
    rtt_us = secs / n * 1e6
    _record(f"udp proxy {host}: {rtt_us:.0f} us per 1400-byte round trip "
            f"({n * 2 * len(payload) / secs / dpip.M:.0f} MB/s)")
    if _target("rtt_us") is not None:
        assert rtt_us <= _target("rtt_us"), f"udp proxy {host}: {rtt_us:.0f} us, limit {_target('rtt_us')}"

