"""RAW IP: dpip echoes packets of protocol 253 back to the sender."""

import os
import socket

import pytest

import dpip


@pytest.mark.parametrize("size", [
    pytest.param(13, id="13B"),
    pytest.param(1000, id="1000B"),
    pytest.param(3000, id="3000B"),
    pytest.param(9000, id="9000B"),
])
def test_raw_echo(size):
    payload = os.urandom(size)
    assert dpip.raw_roundtrip(dpip.RAW_ECHO_PROTO, payload) == payload


def test_raw_other_protocol_dropped():
    """Protocols without a listener are dropped silently."""
    with pytest.raises(socket.timeout):
        dpip.raw_roundtrip(dpip.RAW_ECHO_PROTO + 1, b"x" * 16, timeout=1)


def test_raw_echo_ipv6():
    """The same over IPv6 (the socket gets the payload without the header)."""
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, dpip.RAW_ECHO_PROTO)
    s.bind((dpip.CLIENT1_V6, 0))
    s.settimeout(5)
    s.sendto(b"raw over ipv6", (dpip.DPIP_V6, 0))
    while True:
        data, addr = s.recvfrom(65535)
        if addr[0] == dpip.DPIP_V6:
            break
    s.close()
    assert data == b"raw over ipv6"
