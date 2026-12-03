"""TCP under tc-netem impairment on the TAP: loss, corruption, delay,
reordering, duplication, rate limits.  Data must arrive intact."""

import os

import pytest

import dpip

pytestmark = pytest.mark.netem

K, M = dpip.K, dpip.M
CASES = [
    # id,                   rule,                       size
    ("loss10-4K",           "loss 10%",                 4 * K),
    ("loss10-64K",          "loss 10%",                 64 * K),
    ("loss25-small",        "loss 25%",                 20),
    ("loss1-4M",            "loss 1%",                  4 * M),
    ("loss5-256K",          "loss 5%",                  256 * K),
    ("corrupt3-4K",         "corrupt 3%",               4 * K),
    ("corrupt1-64K",        "corrupt 1%",               64 * K),
    ("delay50-64K",         "delay 50ms",               64 * K),
    ("delay20-loss5-256K",  "loss 5% delay 20ms",       256 * K),
    ("jitter-4K",           "delay 20ms 10ms loss 5%",  4 * K),
    ("reorder25-4K",        "delay 10ms reorder 25%",   4 * K),
    ("reorder10-64K",       "delay 10ms reorder 10%",   64 * K),
    ("dup10-4K",            "duplicate 10%",            4 * K),
    ("dup5-64K",            "duplicate 5%",             64 * K),
    ("burst-loss-4K",       "loss gemodel 10%",         4 * K),
    ("rate1mbit-64K",       "rate 1mbit",               64 * K),
]


@pytest.mark.parametrize("rule,size", [(r, s) for _, r, s in CASES], ids=[c[0] for c in CASES])
def test_echo_impaired(netem, host, rule, size):
    netem(rule)
    dpip.tcp_echo(host, os.urandom(size))


@pytest.mark.parametrize("rule,size", [
    pytest.param("loss 1%", 1 * M, id="loss1-1M"),
    pytest.param("loss 5%", 256 * K, id="loss5-256K"),
])
def test_echo_impaired_client_not_reading(netem, host, rule, size):
    """The client sends everything before reading, so its window closes
    while the echo is in flight: loss recovery must cope with a window
    that shrinks under already-sent data.  (1MB: what the echo server
    holds beyond its window.)"""
    netem(rule)
    dpip.tcp_echo(host, os.urandom(size), serial=True)


@pytest.mark.parametrize("rule,size", [
    pytest.param("loss 10%", 64 * K, id="loss10-64K"),
    pytest.param("corrupt 5%", 4 * K, id="corrupt5-4K"),
    pytest.param("loss 10% delay 10ms", 256 * K, id="loss10-delay10-256K"),
    pytest.param("loss 1%", 2 * M, id="loss1-2M"),
])
def test_proxy_impaired(backend, netem, host, rule, size):
    """Both proxy legs cross the impaired TAP."""
    netem(rule)
    dpip.tcp_proxy(host, os.urandom(size))
