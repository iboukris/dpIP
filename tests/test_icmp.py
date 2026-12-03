"""ICMP echo (ping) over IPv4 and IPv6, from every client address, with
payloads from tiny to several fragments."""

import pytest

import dpip


@pytest.mark.parametrize("src,dst", dpip.PAIRS.values(), ids=dpip.PAIRS.keys())
def test_ping(src, dst):
    dpip.ping(src, dst)


@pytest.mark.parametrize("size", [
    pytest.param(1400, id="near-mtu"),
    pytest.param(3000, id="3-fragments"),
    pytest.param(7000, id="5-fragments"),
    pytest.param(11000, id="8-fragments"),
])
@pytest.mark.parametrize("pair", ["v4", "v6", "vlan4"])
def test_ping_payload(pair, size):
    """Beyond the MTU the request arrives in fragments, is reassembled, and
    the reply is fragmented again."""
    src, dst = dpip.PAIRS[pair]
    dpip.ping(src, dst, size=size)
