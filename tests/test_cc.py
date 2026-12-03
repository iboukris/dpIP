"""dpip as the sender under impairment: netem on what dpip transmits
(netem_tx), so its own loss detection (RACK-TLP, or NewReno without SACK),
congestion control and retransmissions are at work.  The echo and the proxy
carry random data, verified on return.  `make test` runs this module (and
test_netem) under every congestion control and once without SACK; the
lossy throughput is recorded per algorithm."""

import os
import threading
import time

import pytest

import dpip

pytestmark = pytest.mark.cc

K, M = dpip.K, dpip.M
CC = os.environ.get("DPIP_TCP_CC", "cubic")
SACK = os.environ.get("DPIP_TEST_SACK", "1") != "0"
MODE = CC + ("" if SACK else ", no SACK")

TX_CASES = [
    # id,                 rule on dpip's transmissions,     size
    ("loss1-4M",          "loss 1%",                        4 * M),
    ("loss5-1M",          "loss 5%",                        1 * M),
    ("loss20-64K",        "loss 20%",                       64 * K),
    ("delay20-loss2-2M",  "delay 20ms loss 2%",             2 * M),
    ("burst-loss-1M",     "loss gemodel 1% 50%",            1 * M),
    ("reorder25-1M",      "delay 10ms reorder 25% 50%",     1 * M),
    ("jitter-1M",         "delay 10ms 5ms",                 1 * M),
    ("dup5-1M",           "duplicate 5%",                   1 * M),
    ("corrupt1-1M",       "corrupt 1%",                     1 * M),
    ("queue-4M",          "rate 20mbit delay 5ms limit 50", 4 * M),
]


@pytest.mark.parametrize("rule,size", [(r, s) for _, r, s in TX_CASES],
                         ids=[c[0] for c in TX_CASES])
def test_echo_tx_impaired(netem_tx, host, rule, size):
    netem_tx(rule)
    dpip.tcp_echo(host, os.urandom(size))


def test_echo_impaired_both_ways(netem, netem_tx, host):
    netem("delay 5ms loss 2%")
    netem_tx("delay 5ms loss 2% reorder 10%")
    dpip.tcp_echo(host, os.urandom(1 * M))


def test_proxy_impaired_both_ways(backend, netem, netem_tx, host):
    """Four dpip senders: both legs, both directions."""
    netem("loss 1% delay 5ms")
    netem_tx("loss 1% delay 5ms")
    dpip.tcp_proxy(host, os.urandom(2 * M))


def test_http_tail_loss(netem_tx, host):
    """Small responses over a lossy path: losses at the tail of each, where
    no duplicate ACK comes (tail loss probes, or the RTO without SACK)."""
    netem_tx("delay 5ms loss 10%")
    for _ in range(20):
        status, _, body = dpip.http_get(host, "/close", rng="0-9999")
        assert status.startswith("HTTP/1.1 206") and body == dpip.http_body(0, 10000)


def test_flows_share_a_bottleneck(netem_tx, host):
    """Eight downloads through one 20 Mbit/s queue: all finish, and none
    takes more than eight times another's time."""
    netem_tx("rate 20mbit delay 10ms limit 100")
    times, errs = [], []

    def get():
        try:
            t0 = time.monotonic()
            status, _, body = dpip.http_get(host, "/close", rng=f"0-{M - 1}", timeout=60)
            assert status.startswith("HTTP/1.1 206") and body == dpip.http_body(0, M)
            times.append(time.monotonic() - t0)
        except Exception as e:  # noqa: BLE001 - reported below
            errs.append(e)

    threads = [threading.Thread(target=get) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(90)
    assert not errs, errs
    assert len(times) == 8
    assert max(times) <= 8 * min(times), f"unfair: {sorted(times)}"


def test_tcpinfo(host):
    """The connection as dpip sees it: the algorithm and SACK as this run
    configured them, an RTT measured, established."""
    s = dpip.http_connect(host)
    try:
        info = dpip.tcp_info(s)
    finally:
        s.close()
    assert info["cc"] == CC
    assert info["sack"] == int(SACK)
    assert info["state"] == 4  # ESTABLISHED
    assert info["srtt_us"] > 0 and info["min_rtt_us"] <= info["srtt_us"]
    assert info["cwnd"] >= info["mss"]


def test_throughput_lossy(netem_tx, host):
    """8 MB from dpip over a 10 ms round trip with 1% of its packets
    lost, recorded per congestion control with dpip's own counters."""
    netem_tx("delay 10ms loss 1%")
    s = dpip.http_connect(host)
    try:
        t0 = time.monotonic()
        status, _, body = dpip.http_request(s, rng=f"0-{8 * M - 1}")
        dt = time.monotonic() - t0
        info = dpip.tcp_info(s)
    finally:
        s.close()
    assert status.startswith("HTTP/1.1 206") and body == dpip.http_body(0, 8 * M)
    assert info["segs_retrans"] > 0, "1% of some 5800 segments lost, none resent?"
    if CC == "bbr":
        assert info["pacing_rate"] > 0
    with open(os.path.join(dpip.TEMP, "throughput.txt"), "a") as f:
        f.write(f"http get {host}, {MODE}, 10 ms RTT, 1% loss: "
                f"{len(body) / dt / M:.1f} MB/s ({dt:.2f} s; "
                f"{info['segs_retrans']} resent, {info['recoveries']} recoveries, "
                f"{info['timeouts']} RTOs, {info['tlps']} probes, {info['undos']} undone)\n")
