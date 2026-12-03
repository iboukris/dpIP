"""TCP proxy: client -> dpip -> backend echo -> dpip -> client.  The
backend only echoes after EOF, so both FINs have to be relayed."""

import os
import socket

import pytest

import dpip

SIZES = [
    pytest.param(16, id="16B"),
    pytest.param(64 * dpip.K, id="64K"),
    pytest.param(2 * dpip.M, id="2M"),
    pytest.param(16 * dpip.M, id="16M"),
]


@pytest.mark.parametrize("size", SIZES)
def test_proxy_roundtrip(backend, host, size):
    dpip.tcp_proxy(host, os.urandom(size))


def test_proxy_backend_down(host):
    """No backend: the proxy must close the client side promptly instead
    of leaving it hanging."""
    s = socket.socket(dpip.family(host), socket.SOCK_STREAM)
    s.settimeout(10)
    try:
        # the reset can land before connect() returns on a loaded machine
        s.connect((host, dpip.TCP_PROXY_PORT))
        assert s.recv(4096) == b""
    except ConnectionResetError:
        pass
    s.close()


def test_proxy_sequential(backend):
    for i in range(20):
        dpip.tcp_proxy(dpip.DPIP_V4, bytes([i]) * 1000)


def test_proxy_client_done_before_backend_connects(backend):
    """The client half-closes before the proxy's backend connection is up:
    the FIN still reaches the backend, whose EOF comes back to us."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect((dpip.DPIP_V4, dpip.TCP_PROXY_PORT))
    s.sendall(b"early")
    s.shutdown(socket.SHUT_WR)
    got = b""
    while True:
        c = s.recv(4096)
        if not c:
            break
        got += c
    s.close()
    assert got == b"early"
