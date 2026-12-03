# dpIP

A TCP/IP stack for DPDK, derived from lwIP.

Packets are `rte_mbuf`s from end to end; there is no pbuf layer. The stack runs single-threaded on
the lcore that polls the port, and every mutable global is thread-local, so each lcore that calls
`dpip_init()` gets its own instance. The API is lwIP's callback ("raw") API.

Built and tested with DPDK 24.11 on Linux. BSD-3-Clause.

## Features

- **Link:** Ethernet, ARP, 802.1Q sub-interfaces, a driver for any DPDK port, checksum offload in
  both directions.
- **IPv4:** ICMP, fragmentation and reassembly, forwarding.
- **IPv6:** neighbor discovery (router advertisements, SLAAC, DAD, NUD, redirects), ICMPv6, path
  MTU, fragmentation and reassembly, forwarding.
- **TCP:** SACK, timestamps, window scaling, keepalive, Nagle. RACK-TLP loss detection, D-SACK undo.
  CUBIC (default), Reno and BBR v1 behind a pluggable interface, with HyStart++, PRR and pacing.
- **UDP and RAW:** lwIP's API on mbufs.
- **Operation:** one instance per lcore, bounded memory (a cap on control blocks and on half-open
  connections), `rte_log` tracing, per-protocol counters.

`CONFORMANCE.md` checks the stack against the MUSTs of RFC 1122, 1812, 4443, 4861, 8200 and 9293,
one requirement at a time.

## Build

Needs gcc, DPDK through `pkg-config` (shared libraries), glibc 2.25 and Linux 3.17 or later.

```
make                        # libdpip.a, libdpip.so, dpip_app, unit tests; -O0 with ASan/UBSan
make BUILD=release          # -O2
make test                   # unit and integration tests, about seven minutes, no root needed
make BUILD=release install  # libraries, headers and libdpip.pc under PREFIX (/usr/local)
```

The static library is the main target: `dpip_app` and the tests link it, and so does `libdpip.pc`.
Use `-ldpip` for the shared one.

## Use

One port queue on one lcore:

```c
struct dpip_config config = {
        .pktmbuf_pool = pool,           /* packets the stack builds */
        .max_control_blocks = 16384,    /* pcbs, segments, queued packets */
};
struct netif netif;

dpip_init(&config);                     /* an instance for this lcore */
netif_add_ethdev(&netif, port, queue);  /* the port is configured and started */
netif_set_addr(&netif, &ip4, &mask, &gw);
netif_create_ip6_linklocal_address(&netif, 1);
netif_set_default(&netif);
netif_set_link_up(&netif);
netif_set_up(&netif);

struct tcp_pcb *l = tcp_new();
tcp_bind(l, IP_ANY_TYPE, 80);
tcp_listen(l);
tcp_accept(l, on_accept);               /* on_accept sets tcp_recv(), tcp_sent()... */

while (!stop) {
        netif_ethdev_poll(&netif);      /* RX burst into the stack, TX flush */
        sys_check_timeouts();           /* the stack's timers */
}
dpip_fini();
```

```
cc app.c $(pkg-config --cflags --libs libdpip)
```

- [docs/API.md](docs/API.md): what differs from lwIP (mbuf ownership above all), the driver
  contract, the TCP additions, the tunables.
- [example/README.md](example/README.md): `dpip_app`, a complete application with an HTTP server,
  TCP echo, TCP and UDP proxies and a RAW echo.

## Tests

`make test` runs 386 unit tests and 255 integration tests. The unit tests feed hand-built packets to
the stack and drive TCP with a simulated peer, over IPv4 and IPv6. The integration tests run
`dpip_app` against the Linux stack over a TAP device: bulk transfers with the content checked, loss,
corruption, reordering and rate limits from tc-netem in both directions, garbage for every parser, a
SYN flood. The netem tests run again with each congestion control and without SACK. The default
build runs them under ASan and UBSan, and a run fails unless all mbufs and control blocks are
returned.

Each run records its throughput in `tests/temp/throughput.txt`. [docs/TESTING.md](docs/TESTING.md)
has the details.

## Limits

- No IGMP or MLD (all-multicast reception instead). IPv4 options are skipped.
- Weak host model: a packet for any local address is accepted on any interface.
- Reassembly takes at most 8 fragments per datagram (a DPDK build constant).
- IPv4 has one gateway per interface and ignores redirects.
- ARP and ND6 tables hold 64 entries each.
- One instance per port or VF: the NIC, not the stack, picks the queue a frame arrives on.
- `tcp_write()` copies; there is no zero-copy transmit path.

`TODO` has the reasons, the design decisions and what is next.

## License

BSD-3-Clause, as lwIP, where the protocol code started (`LICENSE`).
