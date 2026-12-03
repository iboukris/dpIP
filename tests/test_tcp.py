"""TCP echo server: payload sizes around the segment/window/buffer limits
up to multi-megabyte transfers, concurrency, and misbehaving clients."""

import os
import socket
import struct
import threading
import time

import pytest

import dpip

SIZES = [
    pytest.param(1, id="1B"),
    pytest.param(1448, id="1mss"),
    pytest.param(1449, id="1mss+1"),
    pytest.param(65535, id="rcv-wnd"),
    pytest.param(65536, id="rcv-wnd+1"),
    pytest.param(64 * dpip.K, id="64K"),
    pytest.param(256 * dpip.K, id="256K"),
    pytest.param(2 * dpip.M, id="2M"),
    pytest.param(16 * dpip.M, id="16M"),
]


@pytest.mark.parametrize("size", SIZES)
def test_echo(any_host, size):
    dpip.tcp_echo(any_host, os.urandom(size))


def test_echo_client_not_reading(host):
    """Send 1MB before reading anything: our window closes, the server
    must hold the echo and resume when we read.  (It holds at most 1MB
    beyond its window per connection, then stops reading: more than that
    from a client that never reads would be a deadlock by design.)"""
    dpip.tcp_echo(host, os.urandom(dpip.M), serial=True)


def test_echo_concurrent(host):
    errors = []

    def worker(i):
        try:
            dpip.tcp_echo(host, bytes([i]) * dpip.M)
        except Exception as e:  # noqa: BLE001
            errors.append(f"conn {i}: {e!r}")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, errors


def test_echo_sequential_connections(host):
    """Many short connections in a row: ports and PCBs are recycled."""
    for i in range(50):
        dpip.tcp_echo(host, b"x" * (i + 1))


def test_client_abort_mid_transfer(host):
    """A client that resets the connection while data is in flight must not
    disturb the server; the next echo works."""
    s = socket.socket(dpip.family(host), socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect((host, dpip.ECHO_PORT))
    s.sendall(b"a" * 200000)
    # SO_LINGER with zero timeout turns close() into a RST
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    s.close()
    dpip.tcp_echo(host, b"still alive")


def test_connect_refused(host):
    """No listener on the port: the stack answers with RST."""
    s = socket.socket(dpip.family(host), socket.SOCK_STREAM)
    s.settimeout(5)
    with pytest.raises(ConnectionRefusedError):
        s.connect((host, 6061))
    s.close()


def test_window_scale_negotiated(host):
    """RFC 7323: Linux offers window scaling and dpip answers with its own
    (TCP_RCV_SCALE 4); ss shows wscale:<dpip's>,<ours> for the connection."""
    s = socket.socket(dpip.family(host), socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect((host, dpip.ECHO_PORT))
    out = dpip.run(["ss", "-tin", "dst", f"[{host}]" if ":" in host else host]).stdout
    s.close()
    assert "wscale:4," in out, out


def test_window_beyond_64k(netem):
    """With a 20 ms round trip a 64 KB window caps a connection at about
    3.2 MB/s; dpip's 256 KB window, scaled, lets 8 MB through well under
    the 2.5 s that would take."""
    netem("delay 20ms")	# kernel -> dpip, so the round trip
    data = os.urandom(8 * dpip.M)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(60)
    s.connect((dpip.DPIP_V4, dpip.ECHO_PORT))
    t0 = time.monotonic()
    got = bytearray()

    def reader():
        while len(got) < len(data):
            c = s.recv(65536)
            if not c:
                break
            got.extend(c)

    r = threading.Thread(target=reader)
    r.start()
    s.sendall(data)
    s.shutdown(socket.SHUT_WR)
    r.join(60)
    elapsed = time.monotonic() - t0
    s.close()
    assert bytes(got) == data
    print(f"8 MB echoed in {elapsed:.2f} s over a 20 ms round trip")
    assert elapsed < 1.5, f"{elapsed:.2f} s: window not scaled?"
