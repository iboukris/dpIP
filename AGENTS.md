# AGENTS.md — dpIP

Port of the lwIP TCP/IP stack to DPDK 24.11.  C, single-threaded host stack with
IPv4/IPv6, ARP/ND6, ICMP, TCP, UDP, RAW, forwarding, fragmentation, 802.1Q.  Every
mutable global is `__thread`: `dpip_init(&config)` on an lcore makes an instance there.

## Commands

```bash
make                    # libdpip.a and libdpip.so (src/core), then dpip_app and
                        # src/unit/unit_tests linked against the static one; -O0,
                        # -Werror, ASan/UBSan (any report aborts),
                        # DPIP_DEBUG_INVARIANTS (costly consistency checks)
make BUILD=release      # -O2, fortify, stack canaries, no sanitizers; objects are
                        # rebuilt on a mode switch
make test               # unit binary (lcores 0,1), tests/run.sh (cubic), then the
                        # stress subset under reno, under bbr, and without SACK
                        # with software checksums; ~7 min
make test BUILD=release
make BUILD=release install PREFIX=...   # both libraries, public headers, libdpip.pc
make clean
bash tests/run.sh -k netem     # integration subset; args go to pytest
DPIP_TCP_CC=reno DPIP_TEST_SACK=0 bash tests/run.sh -m cc   # a stress mode by hand
```

Neither target needs root: `run.sh` re-execs under `unshare --user --net -r --mount`.
Build uses `pkg-config --cflags --libs libdpdk` (shared libs).

## Architecture

- `src/core/` — stack; `ipv4/`, `ipv6/`; `ip_frag.c` wraps librte_ip_frag;
  TCP loss detection in `tcp_rack.c` (RACK-TLP), congestion control in
  `tcp_cc.c` (registry, PRR, pacing rate, reno), `tcp_cubic.c`, `tcp_bbr.c`
  behind `tcp_cc.h`, delivery-rate sampling in `tcp_rate.c`, pacing in
  `tcp_output()`;
  `timeouts.c` is a per-lcore timer heap (`dpip_timer`, one-shot, TSC
  resolution) run from `sys_check_timeouts()`; the periodic TCP/ARP/ND6/
  reassembly timers and TCP's per-connection pacing and RACK/TLP timers
  live there (not rte_timer: a stop from a callback must take effect in
  the same pass)
- `src/include/dpip/` — public headers; `prot/` puts lwIP accessor macros over DPDK's
  header structs; `opt.h` is the only tunables file; `debug.h` the logging macros
- `src/unit/` — one binary: `harness.[ch]` (EAL, pool, `dpip_init`, capturing netif,
  IPv4/IPv6 packet and frame builders, simulated TCP peer `test_conn`), `test_*.c`
  suites listed in `main.c`; `test_ethdev.c` drives `netif_add_ethdev` over a
  `net_ring` vdev
- `example/` — `dpip_app`: `main.c` polls port 0 (`netif_add_ethdev`,
  `src/core/ethdev.c`) and runs HTTP range, TCP echo,
  TCP/UDP proxy and RAW (proto 253) servers; all config from environment variables
  (`DPIP_IP4_ADDR`, `HTTP_PORT`, `DPIP_FORWARD`, `DPIP_VLAN_ID`, ...); startup sentinel
  `-- servers started --`
- `tests/` — pytest: `run.sh` (namespace, app, tcpdump), `conftest.py` (fixtures
  `host`, `any_host`, `backend`, `udp_backend`, `netem`, `netem_tx`), `dpip.py` (addresses, clients,
  packet builders), `test_*.py` (`test_cc.py`: dpip sending under impairment)
- `src/Makefile` — canonical list of core sources (both libraries), included by the
  root Makefile
- Docs: `README.md` is the front page and stays short (what it is, features, build,
  a usage sketch, limits; no performance figures); `docs/API.md` what an lwIP user would
  not guess; `docs/TESTING.md` the suite; `example/README.md` dpip_app and its
  variables; `CONFORMANCE.md` the RFC review, one entry per requirement; `TODO` what
  is next, limits, deviations and decisions.  Plain short sentences, no line over 120
  columns (so lists, not wide tables)

## Conventions that bite

- mbuf ownership: input functions and TCP/UDP receive callbacks consume the mbuf (a
  RAW callback only when it returns 1); after any send call the caller still owns its
  mbuf, but only to free it (headers were prepended into it and the driver may still
  hold it; a clone is refused).  `ethernet_input` always frees.
- `rte_pktmbuf_refcnt_update()` walks the whole chain — never call it per segment.
- Logging: `DPIP_DEBUGF(MODULE_DEBUG, ("fmt", ...))` gated by compile-time module flags
  in `opt.h` and at runtime by the `dpip` rte_log level (`--log-level=dpip:debug`).
  `DPIP_ASSERT` panics; `DPIP_ERROR` logs and runs a handler.
- `dpip_init(&config)` per lcore: packets come from `config.pktmbuf_pool`
  (kept in the thread-local `dpip_pktmbuf_pool`), control blocks from
  `memp_malloc()` (capped by `max_control_blocks`, malloc unless
  `config.allocator`); a second `dpip_init()` before `dpip_fini()` is -EBUSY;
  `dpip_fini()` releases the instance, never from a callback the stack runs.
- Weak host model: a packet for any local address is accepted on any netif.
- Object files live next to sources; `-MMD` dependency files (`*.d`) are generated.

## Test environment

- `tests/run.sh`: TAP vdev `dpip0`; dpip at `10.123.0.1` / `fc00:1::1`, kernel side
  `10.123.0.2-3` / `fc00:1::2-3` (nodad); VLAN 100 child `dpip0.100`: dpip
  `10.123.100.1` / `fc00:100::1`, kernel `10.123.100.2` / `fc00:100::2`.  Forwarding
  on.  Exports `DPIP_APP_PID` for the health check.
- `tests/temp/`: `dpip_app.log` (stack debug log), `dpip0.pcap` (first 256 bytes of
  each packet), `pytest.log`, `unit-tests.log` (stack debug log with a `RUN` line per
  test); the stress reruns in `temp/<cc>/` and `temp/nosack/` (that one also with
  `DPIP_CKSUM_OFFLOAD=0`); `make test` keeps the three previous runs as `temp1..3`.
- Fixtures `netem` (impairs what reaches dpip, TAP root qdisc) and `netem_tx`
  (what dpip sends: a filter on the TAP PMD's ingress qdisc redirects to `ifb0`).
  The capture sees dpip's packets before `netem_tx` drops them.
- Per-test timeout `TEST_TIMEOUT` (default 60 s).  A dead `dpip_app` aborts the run;
  after pytest the runner stops the app and fails if any mbuf or control block is
  still in use or the app's exit status is not 0.  `DPIP_LCORE` moves the app off
  core 1.
  Throughput goes to `tests/temp/throughput.txt` and the pytest summary.
- Unit tests build IPv4/IPv6 packets and feed `ip4_input`/`ip6_input` (frames:
  `ethernet_input`); the TCP suite runs twice (IPv4 and IPv6 peer); the run asserts the
  mbuf pool and the control-block allocator are back at baseline (most suites after
  each test too).  The harness sums with its own code (`test_transport_cksum`), not
  the stack's, and checks every TCP segment a test decodes.
- A few unit tests measure real time (`test_tcp_pacing`, `test_tcp_hystart`,
  `test_tcp_rate_sample`, the BBR ones): a second test binary or a build on the same
  cores makes them fail.  Never run two at once on the same lcores.

## Rules

- Never sweep test failures under the rug; investigate root cause before retrying.
  Do not run the tests in a loop; once is enough, twice for flakiness.
- Each self-consistent logical change gets its own commit, only with `make test` passing.
- Comments highlight the unexpected; don't restate the code.  Commit messages: one-liner
  preferred, detail only where it adds signal.
- Keep TODO current: what is next, limits, decisions; what was done goes in the commit
  message.  A change of behaviour updates its CONFORMANCE entry and the docs that state
  it in the same commit.
