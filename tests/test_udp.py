"""UDP proxy: datagrams client -> dpip -> backend echo -> dpip -> client,
including datagrams that cross each leg in fragments."""

import os
import socket

import pytest

import dpip


@pytest.mark.parametrize("size", [
    pytest.param(16, id="16B"),
    pytest.param(1400, id="1400B"),
    pytest.param(3000, id="3000B"),
    pytest.param(9000, id="9000B"),
    pytest.param(None, id="max"),
])
def test_udp_proxy(udp_backend, any_host, size):
    data = os.urandom(size or dpip.max_datagram(any_host))
    assert dpip.udp_roundtrip(any_host, dpip.UDP_PROXY_PORT, data) == data


def test_udp_proxy_many(udp_backend, host):
    """Each datagram gets its own forwarding flow; nothing is lost or mixed."""
    s = socket.socket(dpip.family(host), socket.SOCK_DGRAM)
    s.settimeout(5)
    for i in range(50):
        msg = bytes([i]) * 100
        s.sendto(msg, (host, dpip.UDP_PROXY_PORT))
        got, _ = s.recvfrom(65535)
        assert got == msg, f"datagram {i}"
    s.close()


def test_udp_unbound_port_unreachable(host):
    """No listener: dpip answers with ICMP port unreachable, which the
    kernel reports on a connected socket."""
    s = socket.socket(dpip.family(host), socket.SOCK_DGRAM)
    s.settimeout(2)
    s.connect((host, 6869))
    s.send(b"nobody home")
    with pytest.raises(ConnectionRefusedError):
        s.recv(1024)
    s.close()
