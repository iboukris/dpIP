# Using dpIP

The protocol API is lwIP's callback API (`tcp_new`, `tcp_bind`, `tcp_listen`, `tcp_accept`,
`tcp_recv`, `tcp_recved`, `tcp_write`, `tcp_output`, `tcp_sent`, `tcp_close`, `udp_*`, `raw_*`) with
`struct rte_mbuf *` in place of `struct pbuf *`. This page covers what an lwIP user would not guess.
The headers in `src/include/dpip/` document each function, and `example/` is a complete application.

## Instance and poll loop

```c
struct dpip_config config = {
        .pktmbuf_pool = pool,           /* packets the stack builds */
        .max_control_blocks = 16384,    /* 0: no cap */
        .allocator = NULL,              /* NULL: malloc()/free() */
};

dpip_init(&config);
/* netifs, pcbs */
while (!stop) {
        netif_ethdev_poll(&netif);      /* RX burst into the stack, TX flush */
        sys_check_timeouts();           /* TCP, ARP, ND6, reassembly, dpip_timers */
}
dpip_fini();
```

- Each lcore that calls `dpip_init()` gets its own instance. A second call before `dpip_fini()`
  returns `-EBUSY`. Instances share nothing, and an instance must only be used from its own thread.
- Control blocks (pcbs, TCP segments, packets queued for address resolution) come from
  `config.allocator`, at most `max_control_blocks` at a time. Past the cap the stack drops what it
  cannot allocate: a SYN, a queued packet, a `tcp_write()` (`ERR_MEM`).
- `dpip_fini()` aborts every connection (err callbacks run), cancels every pending `dpip_timer`,
  frees every bound pcb and removes every netif. Do not call it from a callback the stack runs.
  Afterwards `dpip_control_blocks_in_use()` is 0, unless the application still holds pcbs it never
  bound.
- Settings belong to the instance and start from their defaults at `dpip_init()`: forwarding (off),
  the ICMP error rate, the default congestion control.
- `struct dpip_timer` (`timeouts.h`) is a one-shot timer with the TSC's resolution, run from
  `sys_check_timeouts()`. Stopping one takes effect at once, also from another timer's callback.

## Interfaces

`netif_add_ethdev(&netif, port, queue)` is the driver for a DPDK port that the application has
configured and started. It reads the MAC address and MTU, uses the port's IPv4, TCP and UDP checksum
offloads in both directions, turns on all-multicast reception, and transmits through a buffer that
`netif_ethdev_poll()` flushes. It refuses a port configured with
`RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE`, or without `MULTI_SEGS` when the PMD offers it, because the
stack sends chains and keeps references.

Any other link is a netif with its own `init` function, as in lwIP. It fills `hwaddr`, `mtu`,
`flags` and the `output`, `output_ip6` and `linkoutput` functions. `linkoutput` must take its own
reference (`rte_pktmbuf_refcnt_update(p, 1)`); the stack keeps the one it has.

`netif_add_vlan(&vlan, &parent, vid)` adds an 802.1Q sub-interface that sends through its parent's
driver. `ip_set_forwarding(1)` makes the instance a router between its netifs.

A static IPv6 address (`netif_add_ip6_address()`) is usable at once, without duplicate address
detection. Link-local and autoconfigured addresses run it.

## mbuf ownership

- A TCP or UDP receive callback owns the mbuf, whatever it returns. A RAW callback returns 1 when it
  took the mbuf and 0 to leave it to the stack.
- After `udp_send*()`, `raw_send*()` or `ethernet_output()` the caller still owns its mbuf, but only
  to free it: the headers were prepended into it and the driver may still be sending it. Sending it
  again before then, or sending an `rte_pktmbuf_clone()` of it, is refused.
- `tcp_write()` copies from a plain buffer. There is no zero-copy path.
- `rte_pktmbuf_refcnt_update()` walks the whole chain. Never call it per segment.

## TCP

Differences from lwIP:

- `tcp_listen()` needs a bound pcb and returns an error code, not a new pcb: the pcb itself becomes
  the listener.
- `tcp_write()` on a connection in SYN-SENT returns `ERR_CONN`. Write from the connected callback.
- The sent callback's length, `tcp_sndbuf()` and `tcp_recved()` are 32-bit.
- The accept callback gets a NULL pcb with `ERR_MEM` when a SYN was refused for lack of control
  blocks. The callback and the listener's `tcp_arg()` are read when the handshake completes, not
  when the SYN arrives.
- `tcp_close()` hands the pcb to the stack. After `tcp_shutdown(pcb, 0, 1)` the pcb is still yours,
  to receive on and to close. If you never close it, it is freed once both FINs are acknowledged and
  the err callback gets `ERR_CLSD`.
- A hard ICMP error that quotes a SYN ends the connection attempt. A connected UDP pcb's receive
  callback gets a NULL mbuf when an ICMP error quotes one of its datagrams.
- A listener's settings (Nagle, keepalive, congestion control, pacing) go to the connections it
  accepts.

Additions (`tcp.h`):

- `tcp_set_congestion_control(pcb, "cubic" | "reno" | "bbr")`, per connection or listener;
  `tcp_set_default_congestion_control()` for the instance.
- `tcp_cc_register(&ops)`: your own congestion control (`tcp_cc.h`).
- `tcp_set_pacing(pcb, on)` and `tcp_set_max_pacing_rate(pcb, bytes_per_s)`. BBR always paces; the
  others on request.
- `tcp_set_keepalive(pcb, idle_ms, intvl_ms, cnt)`, off by default.
- `tcp_get_info(pcb, &info)`: RTT, windows, rates and retransmission counters, like Linux's
  `TCP_INFO`.

## Bounds

Nothing is preallocated per connection. What an instance can hold is bounded by `max_control_blocks`
and by these compile-time constants in `opt.h`, the only tunables file:

- `TCP_WND`, `TCP_RCV_SCALE`: a 256 KB receive window, announced with a scale of 4 (64 KB to peers
  that do not scale).
- `TCP_SND_BUF`: a 256 KB send buffer per connection.
- `TCP_OOSEQ_MAX_MBUFS`: 256 mbufs of out-of-order data per connection, none while the pool is
  short.
- `TCP_SYN_RCVD_MAX`: 1024 half-open connections. Past it, or out of control blocks, the oldest is
  recycled; an established connection never is.
- `TCP_PCB_HASH_ENTRIES`: 16384 connections found by hash, any beyond that by walking the list.
- `ARP_TABLE_SIZE`, `DPIP_ND6_NUM_NEIGHBORS`, `DPIP_ND6_NUM_DESTINATIONS`: 64 entries each, recycled
  past that.
- `ARP_QUEUE_LEN`, `MEMP_NUM_ND6_QUEUE`: 8 packets waiting per ARP entry, 20 for all ND6 neighbors.
- `IP_REASS_MAX_ENTRIES`, `IP_REASS_MAXAGE`: 256 datagrams in reassembly for 15 s, 8 fragments each.
  A full table drops its oldest.
- `ICMP_ERROR_RATE`: 100 ICMP errors sent per second.

## Logging and counters

Logging uses the `dpip` rte_log type, NOTICE by default. `--log-level=dpip:debug` turns on the
per-module traces that `opt.h` compiles in: state changes, errors, retransmissions and resets (the
per-packet traces are off). `stats_display()` logs the per-protocol counters in `dpip_stats`
(`stats.h`): packets sent, received and dropped, by reason.
