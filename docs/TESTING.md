# Testing dpIP

```
make test                   # sanitizer build: unit tests, then the integration suite
make test BUILD=release     # the same on the -O2 build
bash tests/run.sh -k netem  # the integration suite alone; arguments go to pytest
```

No root is needed. On top of the build's requirements the integration suite needs python3 with
pytest, unprivileged user namespaces (`unshare`), iproute2 (`ip`, `tc`, `ss`), `ping`, `sysctl`,
`tcpdump`, `curl`, and the kernel's tun, 8021q, ifb and netem support.

## What runs

1. **Unit tests** (`src/unit/`, one binary on lcores 0 and 1, 386 tests, 20 seconds). Hand-built
   IPv4 and IPv6 packets go into the stack through a capturing netif; the ethdev driver is tested
   over a `net_ring` port. The TCP suite talks to a simulated peer and runs twice, with an IPv4 and
   an IPv6 peer. A multicore suite runs two instances on two lcores at once. The harness has its own
   checksum code and verifies the checksum of every TCP segment a test looks at. The run fails
   unless the mbuf pool and the control-block allocator are back at their baseline; most suites
   check that after each test as well.
2. **Integration tests** (`tests/`, pytest, 255 tests, 90 seconds). `tests/run.sh` re-executes
   itself in a private user and network namespace, starts `dpip_app` on a TAP device, captures the
   first 256 bytes of every packet, and runs pytest with the Linux stack as the peer. It then stops
   the app and fails if an mbuf or control block is still in use, or if the app's exit status is not
   0 (a sanitizer report).
3. **Stress reruns**. The 76 tests marked `netem` or `cc` put TCP in both directions under tc-netem
   loss, corruption, delay, reordering, duplication and rate limits. They run again with `reno` and
   with `bbr` as dpip's congestion control, and once with SACK off on the kernel side and checksum
   offload off. Without SACK dpip uses NewReno instead of RACK-TLP; without offload the stack
   computes every checksum itself.

All of it takes about seven minutes.

## The test network

| | dpip_app | Linux |
| --- | --- | --- |
| TAP `dpip0` | `10.123.0.1`, `fc00:1::1` | `10.123.0.2-3`, `fc00:1::2-3` |
| VLAN 100 (`dpip0.100`) | `10.123.100.1`, `fc00:100::1` | `10.123.100.2`, `fc00:100::2` |

Forwarding is on. The `netem` fixture impairs what reaches dpip (the TAP's root qdisc). `netem_tx`
impairs what dpip sends, by redirecting the TAP's ingress through `ifb0`. The capture sees dpip's
packets before `netem_tx` drops them.

## Results

`tests/temp/` holds the last run:

- `unit-tests.log`: the stack's debug log, with a `RUN` line per test.
- `dpip_app.log`: the debug log and the shutdown statistics.
- `dpip0.pcap`, `pytest.log`, `throughput.txt`.
- `reno/`, `bbr/`, `nosack/`: the stress reruns.

`make test` keeps the three previous runs as `tests/temp1..3`.

## Knobs

| | |
| --- | --- |
| `DPIP_TCP_CC=reno\|bbr\|cubic` | dpip_app's congestion control |
| `DPIP_TEST_SACK=0` | SACK off on the kernel side |
| `DPIP_CKSUM_OFFLOAD=0` | the stack computes and verifies every checksum |
| `DPIP_LCORE=n` | the core dpip_app polls on (default 1) |
| `TEST_TIMEOUT=s` | per-test timeout (default 60) |
| `DPIP_MIN_MBPS`, `DPIP_MAX_RTT_US` | turn the recorded throughput figures into limits |
| `TESTDIR=dir` | where the artifacts go |

For example, one stress mode by hand:

```
DPIP_TCP_CC=reno DPIP_TEST_SACK=0 bash tests/run.sh -m cc
```

## Timing

A few unit tests measure real time (`test_tcp_pacing`, `test_tcp_hystart`, `test_tcp_rate_sample`,
the BBR tests) and need the two lcores to themselves. Do not run two test binaries on the same cores
at once, and expect these tests to fail on a busy machine.

Throughput is recorded, not gated. Every run writes its TCP echo, HTTP and UDP figures to
`throughput.txt` and to the pytest summary, and the lossy runs add dpip's own counters from `GET
/tcpinfo`. The unit suite prints the stack-only figures (`test_tcp_throughput`).

## Reading the lossy figures

`test_throughput_lossy` downloads 8 MB over a 10 ms path that loses 1% of dpip's packets. Reno gets
about 1.7 MB/s, CUBIC about 2 and BBR about 14. One download sees some 60 losses, so a figure moves
by 20% from run to run. The gap is expected:

- A loss-based sender is bound by the loss rate. The Mathis formula, MSS / RTT x 1.22 / sqrt(p),
  gives 1.7 MB/s here, which is what Reno gets.
- CUBIC gets a little more: it cuts the window to 0.7 instead of 0.5 and, once back at its previous
  size, grows as fast as Reno (RFC 9438 4.3).
- Linux's own CUBIC and Reno, sending to Linux through the same netem rule, get 1.4-1.9 MB/s.
- BBR models the path's rate and does not take random loss for congestion.

The counters in `throughput.txt` show a healthy sender: about 1% of the segments resent, no
timeouts.

## Coverage

What every run exercises, beyond each protocol's ordinary paths:

- Both IP versions for every transport test, and the VLAN sub-interface for the application-level
  ones.
- TCP against a simulated peer: handshakes, simultaneous open and close, half-close, out-of-order
  data, zero windows and persist, keepalive, RST validation, SACK recovery, RACK reordering, tail
  loss probes, D-SACK undo, PRR, HyStart++, pacing, CUBIC, BBR, allocation failures.
- TCP against Linux: echo and proxy transfers up to 16 MB, a 32 MB HTTP body whose every byte
  encodes its offset, 300 connections on one listener, clients that reset mid-transfer or never
  read.
- Garbage: random and truncated payloads for every protocol, with valid checksums so that the
  parsers see them; random TCP headers aimed at the listening ports; incomplete, overlapping and
  oversized fragments; a burst of 5000 UDP datagrams; a SYN flood of twice the control-block cap.
- Resources: the unit run and the app both end with nothing allocated.

Not covered: a physical NIC. The TAP PMD does checksum offload in software, so that path is
exercised, but timing, RSS and hardware offloads are not.

`CONFORMANCE.md` names the test behind each requirement.
