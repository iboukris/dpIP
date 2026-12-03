"""ICMP echo (ping) over IPv4 and IPv6, from every client address."""

import pytest

import dpip


@pytest.mark.parametrize("src,dst", dpip.PAIRS.values(), ids=dpip.PAIRS.keys())
def test_ping(src, dst):
    dpip.ping(src, dst)


@pytest.mark.parametrize("size", [
    pytest.param(1400, id="near-mtu"),
])
@pytest.mark.parametrize("pair", ["v4", "v6"])
def test_ping_payload(pair, size):
    src, dst = dpip.PAIRS[pair]
    dpip.ping(src, dst, size=size)
