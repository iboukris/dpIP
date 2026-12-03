# CONFORMANCE — dpIP against the requirements RFCs

A review of the MUST, MUST NOT and SHALL requirements of RFC 1122, 1812, 4443, 4861, 8200 and 9293
(with RFC 826, 2018, 4291 and 7323) that apply to what the stack implements: a single-homed host,
and a router when `ip_set_forwarding()` is on, with IPv4, IPv6, ARP, ND6, ICMP, ICMPv6, TCP, UDP,
RAW, fragmentation and reassembly, and 802.1Q. It was made by reading the code and is kept current
as the code changes.

Each entry gives the status, the requirement, then the code that meets it and the test that covers
it, where there is one. The status is **Met**, **Not met**, **Deviates** (done differently or in
part) or **N/A** (outside what the stack implements). `TODO` ("Deviations from the RFCs") gives the
reasons for the entries that are Not met or Deviate; all are deliberate.

The last section lists the TCP congestion control and loss recovery specifications the sender
follows. They are not host requirements, but what the sender does is recorded there in the same
form.

## IPv4 layer — RFC 1122 §3

- **Met** — RFC 1122 3.1 configuration switch for embedded gateway, default non-gateway.
  `ip.c:ip_set_forwarding()`, default off in every instance (`ip_init`);
  `test_forward.c::test_forwarding_disabled`, `test_two_instances_concurrently`.
- **Met** — RFC 1122 3.2.1.1 silently discard version != 4.
  `ip4.c:ip4_input` (`IPH_V`); `tests/test_robustness.py::test_random_ipv4_payloads`.
- **Met** — RFC 1122 3.2.1.2 verify IP header checksum, discard bad datagram.
  `ip4.c:ip4_input` always verifies, unless the port's RX verdict in `ol_flags` decided
  (`inet_chksum.h:dpip_rx_ip_cksum`; not for a packet the device typed as a tunnel, whose verdicts
  are the inner headers': that one is summed in software, `test_udp_rx_tunnel_verdicts`);
  `tests/test_robustness.py::test_bad_ip_checksum_dropped`.
- **Met** — RFC 1122 3.2.1.3 subnet addressing (RFC 950).
  `ip4.c:ip4_route` masks with `netif_ip4_netmask`; `etharp.c:etharp_output`.
- **Met** — RFC 1122 3.2.1.3 source address of sent datagrams is one of the host's addresses.
  `ip4.c:ip4_output_if` (netif address when ANY); `udp.c:udp_sendto`; `tcp.c:tcp_connect`.
- **Met** — RFC 1122 3.2.1.3 silently discard datagram not destined for the host.
  `ip4.c:ip4_input_accept` (unicast, limited broadcast), multicast only on an up netif.
- **Met** — RFC 1122 3.2.1.3 silently discard datagram with a broadcast/multicast source.
  `ip4.c:ip4_input` drops a broadcast source, limited or directed on any netif
  (`ip4_addr_isbroadcast_any`), and multicast and loopback sources.
- **Met** — RFC 1122 3.2.1.4 support reassembly.
  `ip_frag.c:ip4_reass`; `test_ip_frag.c::test_ip4_reassemble_out_of_order`;
  `tests/test_icmp.py::test_ping_payload[8-fragments]`.
- **Met** — RFC 1122 3.2.1.6 transport layer can set TOS.
  `pcb->tos` passed by `udp.c:udp_sendto`, `tcp_out.c:tcp_output_segment`, `raw.c`.
- **Met** — RFC 1122 3.2.1.7 MUST NOT send a datagram with TTL 0.
  `IP_DEFAULT_TTL` 255 (`opt.h`), `pcb->ttl` defaults; the stack never originates TTL 0.
- **Met** — RFC 1122 3.2.1.7 MUST NOT discard a received datagram because TTL < 2.
  `ip4.c:ip4_input` has no TTL test on local delivery.
- **Met** — RFC 1122 3.2.1.7 transport can set TTL; fixed TTL configurable.
  `pcb->ttl` (TCP/UDP/RAW); `IP_DEFAULT_TTL` compile-time.
- **N/A** — RFC 1122 3.2.1.8 IP options (send, pass up, ignore unknown, source route).
  options skipped, not interpreted (README Limits); IHL honoured by `ip4_input`/`icmp_input`.
- **Met** — RFC 1122 3.3.1.1 address mask in local/remote decision; operate with no gateway.
  `ip4.c:ip4_route`; `etharp.c:etharp_output` uses the gateway only off-subnet.
- **Deviates** — RFC 1122 3.3.1.2 default gateway when no route; support multiple default gateways.
  one gateway per netif: a single-homed host by design (TODO).
- **Not met** — RFC 1122 3.3.1.4 / 3.3.1.5 detect next-hop gateway failure and switch.
  no dead-gateway detection: single gateway by design (TODO).
- **Met** — RFC 1122 3.3.1.6 manual configuration method.
  `netif_set_addr`; `dpip_app` env `DPIP_IP4_ADDR`/`DPIP_IP4_GW` (`example/main.c`).
- **Met** — RFC 1122 3.3.2 reassemble at least 576 bytes.
  8 × 1480 B (`RTE_LIBRTE_IP_FRAG_MAX_FRAG`); `test_ping_payload[8-fragments]`.
- **Met** — RFC 1122 3.3.2 transport can learn MMS_R.
  `tcp.c:tcp_eff_send_mss_netif` derives MSS from `netif->mtu`.
- **Met** — RFC 1122 3.3.2 reassembly timeout exists.
  `IP_REASS_MAXAGE` 15 s (`opt.h`), `ip_frag.c:ip_frag_tmr` every 1 s (`timeouts.c`).
- **Met** — RFC 1122 3.3.2 ICMP Time Exceeded on reassembly timeout (fragment 0 received).
  `ip_frag.c:ip_frag_timed_out` sends time exceeded code 1 for an expired entry that holds fragment
  0; over IPv4 `icmp_send_response`'s rules apply (no error about an ICMP error, nor about a
  datagram to a broadcast or multicast address), over IPv6 it checks the same itself; a datagram
  evicted early to make room in a full table did not time out and draws none (`reass_make_room`);
  `test_reassembly_timeout`, `test_reassembly_table_full`.
- **Met** — RFC 1122 3.3.3 pass MMS_S to transport; never send larger than MMS_S.
  `ip4.c:ip4_output_if` fragments above `netif->mtu` (`ip4_frag_output`); `tcp_eff_send_mss_netif`
  caps MSS at MTU−40; `test_ip_frag.c::test_ip4_fragment_output`.
- **Met** — RFC 1122 3.3.3 honour DF on local fragmentation.
  stack-built packets have DF clear; HDRINCL with DF above MTU is refused by
  `rte_ipv4_fragment_packet` (ERR_VAL).
- **Met** — RFC 1122 3.3.4.2 application can choose the local IP address.
  `udp_bind`/`tcp_bind`/`raw_bind` with an address; weak host model documented (README).
- **Met** — RFC 1122 3.3.6 recognise every broadcast form (limited, net-, subnet-,
  all-subnets-directed) as destination.
  `ip4_addr.c:ip4_addr_isbroadcast_u32`: limited and subnet-directed (the classful net-directed
  forms are obsolete), none on a /31 (RFC 3021); `test_ip4_addr_classify`, `test_udp` (broadcast
  delivery), `test_directed_broadcast`.
- **Met** — RFC 1122 3.3.6 IP destination is a legal broadcast/multicast when sent as link-layer
  broadcast.
  `etharp.c:etharp_output` uses `ethbroadcast` only for `ip4_addr_isbroadcast` destinations,
  01:00:5e mapping for multicast.
- **N/A** — RFC 1122 3.3.7 multicast group membership, IGMP, all-hosts join.
  no IGMP (README Limits); multicast to an up netif is handed up unfiltered.
- **Met** — RFC 1122 3.4 pass interface identity up; transport can send ICMP.
  `ip_data.current_netif`, `pcb->netif_idx`; RAW pcb with `IP_PROTO_ICMP`.

## ICMPv4 — RFC 1122 §3.2.2

- **Met** — RFC 1122 3.2.2 silently discard ICMP message of unknown type.
  `icmp.c:icmp_input` default branch.
- **Met** — RFC 1122 3.2.2 error quotes IP header + at least 8 data octets, unchanged.
  `icmp.c:icmp_send_response` quotes `IPH_HL_BYTES` + 8.
- **Met** — RFC 1122 3.2.2 demux ICMP errors to the transport protocol.
  Destination Unreachable, Time Exceeded and Parameter Problem go through `ip.c:ip_icmp_unreach` to
  TCP and UDP; Redirect and Source Quench are dropped (TODO).
- **Met** — RFC 1122 3.2.2 MUST NOT send ICMP error in response to an ICMP error.
  `icmp.c:icmp_error_forbidden`, which `icmp_send_response` runs for every error (local, forwarding,
  reassembly timeout); `test_forward.c::test_forward_errors_about_errors`.
- **Met** — RFC 1122 3.2.2 MUST NOT send ICMP error for IP broadcast/multicast destination.
  `icmp_error_forbidden` (multicast, or a broadcast address of any netif); `udp.c:udp_input` sends
  no port unreachable for them either; `test_icmp.c::test_icmp_protocol_unreachable`.
- **Met** — RFC 1122 3.2.2 MUST NOT send ICMP error for a link-layer broadcast.
  `ethernet.c` records a broadcast/multicast destination MAC for the frame's life
  (`ethernet_rx_broadcast`); `icmp_error_forbidden` and `icmp6_send_response` refuse;
  `test_icmp_no_error_for_link_broadcast`.
- **Met** — RFC 1122 3.2.2 MUST NOT send ICMP error for a non-initial fragment.
  local delivery runs on reassembled datagrams (`ip4_input` → `ip4_reass`); for any error:
  `icmp_error_forbidden` (offset ≠ 0); `test_forward_errors_about_errors`.
- **Met** — RFC 1122 3.2.2 MUST NOT send ICMP error for a non-unique source (zero, loopback,
  broadcast, multicast, class E).
  `ip4_input` drops loopback, broadcast (limited, directed on any netif, and 0.0.0.0, which
  `ip4_addr_isbroadcast` counts) and multicast sources before anything answers; class E is treated
  as unicast, as Linux does; `test_icmp_no_error_to_unspecified_source`.
- **Met** — RFC 1122 3.3.8 return ICMP errors when not prohibited.
  port unreachable (`udp.c`), protocol unreachable (`ip4.c`), TE / frag-needed when forwarding;
  `tests/test_udp.py::test_udp_unbound_port_unreachable`.
- **Met** — RFC 1122 3.2.2.1 pass Destination Unreachable to transport; treat as hint only.
  `icmp_input` ICMP_DUR → `ip_icmp_unreach` (codes 2–4 hard); `tcp.c:tcp_icmp_unreach` aborts only
  SYN-SENT on hard codes, and only when the quoted sequence number is the SYN's (RFC 5927 4.1);
  `test_icmp.c::test_icmp_unreach_connect_ipv4`.
- **Not met** — RFC 1122 3.2.2.2 update routing on Redirect (host and net).
  ICMP Redirect is ignored by design: single gateway, no route cache (TODO).
- **Met** — RFC 1122 3.2.2.3 / RFC 6633 Source Quench: never send, silently discard.
  never generated; dropped in `icmp_input`.
- **Met** — RFC 1122 3.2.2.4 pass Time Exceeded to transport.
  `icmp_input` → `ip_icmp_unreach(..., hard = 0)`; `test_icmp_unreach_udp_*` (time exceeded case).
- **Met** — RFC 1122 3.2.2.5 pass Parameter Problem to transport.
  same path as Time Exceeded.
- **Met** — RFC 1122 3.2.2.6 implement Echo server.
  `icmp_input` ICMP_ECHO; `test_icmp.c::test_icmp_echo_ipv4`; `tests/test_icmp.py::test_ping`.
- **Met** — RFC 1122 3.2.2.6 Echo Reply source = specific-destination of the request.
  `icmp_input`: `src = ip4_current_dest_addr`; a request to a broadcast or multicast address is not
  answered (the 3.2.2.6 MAY); `test_icmp_no_echo_to_broadcast`.
- **Met** — RFC 1122 3.2.2.6 Echo Reply carries all request data.
  reply built in place; fragmented when above MTU; `test_ping_payload` up to 11 000 B.
- **Met** — RFC 1122 3.2.2.6 pass Echo Reply to the ICMP user.
  `raw.c:raw_input` runs before `icmp_input`; `tests/test_raw.py::test_raw_echo` exercises RAW
  delivery.
- **N/A** — RFC 1122 3.2.2.6 reverse Source Route in Echo Reply.
  IP options not interpreted.
- **Met** — RFC 1122 3.2.2.9 MUST NOT send Address Mask Reply unless authoritative; static mask
  configurable.
  never sent; `netif_set_addr`.
- **Met** — ICMP checksum verified on every received message (RFC 792; not a MUST in 1122).
  `icmp_input` always verifies; `test_icmp.c::test_icmp_bad_checksum_dropped`.

## Router role (forwarding switch) — RFC 1812, RFC 1191, RFC 2644, RFC 3927

- **Met** — RFC 1812 5.2.2 header validation before forwarding (length, checksum, version, IHL,
  total length).
  `ip4_input` validates version, IHL, checksum and total length before `ip4_forward`.
- **Met** — RFC 1812 5.3.1 decrement TTL by at least one.
  `ip4.c:ip4_forward`; `test_forward.c::test_forward_too_big` asserts TTL 63.
- **Met** — RFC 1812 5.3.1 TTL expired: discard and send Time Exceeded code 0 (unless multicast).
  `ip4_forward` (TTL ≤ 1); `test_forward.c::test_forward_ttl_expired`;
  `tests/test_forward.py::test_forward_ttl_expired_is_not_delivered`.
- **Met** — RFC 1812 4.2.2.9 MUST NOT discard a packet addressed to the router because TTL is 0/1;
  MUST NOT forward TTL 0.
  no TTL test on local delivery; forwarding drops TTL ≤ 1.
- **Met** — RFC 1812 4.3.2.7 no ICMP error for: ICMP errors, header-invalid, broadcast/multicast,
  link-layer broadcast, invalid source, non-first fragment.
  `icmp.c:icmp_error_forbidden` (ICMP errors, later fragments, broadcast/multicast destinations,
  link-layer broadcast), `ip4_input` header and source checks, `ip_icmp_error_allowed`;
  `test_forward_errors_about_errors`.
- **Met** — RFC 1812 4.3.2.3 quoted header identical to what was received (forwarding modifications
  allowed).
  `icmp_send_response` copies the packet; `ip4_forward` sends Time Exceeded and frag-needed before
  it decrements the TTL; `test_forward_too_big` asserts the quoted TTL 64.
- **Met** — RFC 1812 4.3.2.4 ICMP source is an address of the sending interface.
  `icmp_send_response` → `ip4_output_if(q, NULL, …)` fills the netif address.
- **Met** — RFC 1812 5.3.4 MUST NOT forward a packet received as link-layer broadcast/multicast
  unless destined to IP multicast.
  `ip4_input`/`ip6_input` forward only with `!ethernet_rx_broadcast`; unicast frames for another MAC
  dropped in `ethernet_input`; `test_forward.c::test_forward_link_layer_destination`.
- **Met** — RFC 1812 5.2.7.1 no route: Destination Unreachable (net).
  `ip4.c:ip4_forward` → `icmp_dest_unreach(ICMP_DUR_NET)`; `test_forward_no_route`.
- **Met** — RFC 1812 4.3.2.8 able to rate-limit originated ICMP errors.
  `ip.c:ip_icmp_error_allowed`, `ICMP_ERROR_RATE`, `ip_icmp_error_rate_set()`;
  `test_icmp_error_rate_limit`.
- **Met** — RFC 1812 4.2.2.7 / 5.2.6 fragment when needed and DF clear.
  `ip4_forward` → `ip4_frag_output`; `test_forward_too_big` (two fragments);
  `tests/test_forward.py::test_forward_fragments`.
- **Met** — RFC 1812 5.2.6 / RFC 1191 §4 DF set and too big: Destination Unreachable code 4 **with
  the next-hop MTU**.
  `icmp.c:icmp_frag_needed` carries the next-hop MTU; `test_forward_too_big`.
- **Met** — RFC 2644 (updates 1812 5.3.5.2) directed broadcasts not forwarded by default.
  directed broadcasts are recognised, accepted locally and never forwarded (`ip4_input` does not
  forward broadcast destinations).
- **Met** — RFC 3927 §7 MUST NOT forward a packet with 169.254/16 source **or** destination.
  `ip4_forward` drops link-local source and destination; `test_forward_link_local_source`.
- **Met** — RFC 8200 §5 / RFC 4443 3.2 IPv6: never fragment, send Packet Too Big with the MTU.
  `ip6.c:ip6_forward` → `icmp6_packet_too_big(mtu)`; `test_forward_too_big` asserts MTU 1500.
- **Met** — RFC 8200 §3 IPv6 hop limit decrement; Time Exceeded when exhausted.
  `ip6_forward`; `test_forward.c::test_forward_ipv6`, `test_forward_errors_about_errors`.
- **Met** — RFC 4291 2.5.6 routers MUST NOT forward link-local source or destination.
  `ip6_forward` drops link-local source and destination; `test_forward_link_local_source`.
- **Met** — RFC 4861 7.2.4 a router MUST set the R flag in Neighbor Advertisements.
  `nd6_send_na` sets R while `ip_forwarding()`; `test_icmp6_neighbor_solicitation`.

## UDP — RFC 1122 §4.1, RFC 768, RFC 8200 §8.1

- **Met** — RFC 1122 4.1.3.1 send Port Unreachable when no listener (SHOULD; listed for
  completeness).
  `udp.c:udp_input`; `test_icmp.c::test_icmp_port_unreachable_ipv4/ipv6`;
  `tests/test_udp.py::test_udp_unbound_port_unreachable`.
- **N/A** — RFC 1122 4.1.3.2 IP options in UDP.
  options not interpreted.
- **Deviates** — RFC 1122 4.1.3.3 pass ICMP messages up to the application.
  delivered to a connected pcb only, as Linux without IP_RECVERR (`udp.c:udp_icmp_unreach`; TODO).
- **Met** — RFC 1122 4.1.3.4 generate and check checksums; checksumming on by default.
  `udp.c:udp_sendto` (always unless `UDP_FLAGS_NOCHKSUM`, IPv4 only); `udp_input` verifies, unless
  the RX verdict decided (never a tunnel packet's); `test_udp.c` "bad checksum not delivered",
  `test_udp_rx_tunnel_verdicts`.
- **Met** — RFC 1122 4.1.3.4 silently discard a bad non-zero checksum; zero = none (IPv4).
  `udp_input` (verify when the field is non-zero, or always over IPv6); `test_udp.c` "zero checksum
  handled per IP version".
- **Met** — RFC 8200 8.1 IPv6: checksum mandatory on send; discard zero checksum on receive.
  `udp_sendto` (`IP_IS_V6` forces it), `udp_input` (a zero field over IPv6 is discarded).
- **Met** — RFC 768 Length field bounds the datagram (≥ 8, ≤ IP payload).
  `udp_input` length check + `pbuf_realloc`; `test_udp.c` "length beyond the packet dropped",
  "trimmed to the UDP length".
- **Met** — RFC 1122 4.1.3.5 pass the specific-destination address to the application.
  `ip_current_input()` gives the packet being delivered to a receive callback,
  `ip_current_dest_addr()` the address it came to; `test_udp` (unicast and broadcast cases).
- **Met** — RFC 1122 4.1.3.5 application can specify local IP or wildcard.
  `udp.c:udp_bind`.
- **Met** — RFC 1122 4.1.3.6 discard datagrams with an invalid (broadcast/multicast) IP source.
  `ip4_input` / `ip6_input` source checks (caveats in the IP table).
- **Met** — RFC 1122 4.1.3.6 send only a valid IP source.
  `udp_sendto` source selection, `ip6_select_source_address`.
- **Met** — RFC 1122 4.1.4 application can set TTL and TOS.
  `udp_pcb.ttl`, `udp_pcb.tos`.

## TCP — RFC 1122 §4.2, RFC 9293 (MUST-n numbers from RFC 9293), RFC 2018, RFC 5681, RFC 7323

- **N/A** — RFC 1122 4.2.2.1 well-known ports.
  assigned by the application; ephemeral ports 49152–65534 for TCP (a random start per instance,
  then the next free one: `tcp.c:tcp_new_port`) and 49152–65535 for UDP (a random start per bind,
  RFC 6056 Alg. 1: `udp.c:udp_new_port`); `test_tcp_ephemeral_ports`, `test_udp_ephemeral_ports`.
- **Met** — RFC 1122 4.2.2.2 / MUST-60, MUST-61 do not buffer indefinitely; PSH on the last buffered
  segment.
  `tcp_out.c:tcp_write` sets PSH on the tail unless `TCP_WRITE_FLAG_MORE`.
- **Met** — RFC 1122 4.2.2.3 / MUST-1 window treated as unsigned.
  `tcpwnd_size_t`, `tcp_in.c:tcp_receive` (`SND_WND_SCALE`).
- **N/A** — RFC 1122 4.2.2.4 / MUST-30…33, MUST-62 urgent data.
  not implemented (URG ignored, data delivered in-line; lwIP heritage).
- **Met** — RFC 1122 4.2.2.5 / MUST-5, 6, 7, 64 options in any segment; ignore unknown; survive
  illegal length; non-aligned options.
  `tcp_in.c:tcp_parseopt`: one byte-wise walk over the options read flat (split across mbufs or
  not), unknown options skipped by length, a length < 2 or a known option of the wrong length ends
  parsing; `test_tcp_options_across_segments`, `test_tcp_option_kind_at_end`.
- **Met** — RFC 1122 4.2.2.6 / MUST-14 send and receive the MSS option.
  `tcp_out.c:tcp_enqueue_flags` (SYN and SYN-ACK), `tcp_in.c:tcp_applyopt`.
- **Met** — MUST-15 default send MSS 536 (IPv4) / 1220 (IPv6) when no option received.
  `tcp_priv.h:tcp_initial_mss`; `test_tcp_connect_rules`.
- **Met** — MUST-16 effective send MSS = min(received MSS, MTU-derived).
  `tcp.c:tcp_eff_send_mss_netif`; `tcp_in.c:tcp_applyopt` caps a SYN's MSS option to
  `TCP_MIN_MSS`..`DPIP_TCP_MSS` and the route's MTU, a simultaneous open included;
  `test_tcp_syn_mss_route`.
- **Met** — MUST-67 advertised MSS ≤ MMS_R − 20.
  advertised min(`DPIP_TCP_MSS`, MTU − 40, or 60 over IPv6) = 1460 (1440) against a reassembly limit
  of 11 840 B.
- **Met** — RFC 1122 4.2.2.7 / MUST-2, MUST-3 sender computes, receiver checks the checksum.
  `tcp_out.c:tcp_output_segment`; `tcp_in.c:tcp_input` always verifies, unless the RX verdict
  decided (never a tunnel packet's); the unit harness sums every segment a test decodes with its own
  code; `tests/test_netem.py` corruption cases.
- **Deviates** — RFC 1122 4.2.2.9 / MUST-8 clock-driven ISN selection (MUST-9 not externally
  computable).
  `tcp.c:tcp_next_iss` returns `DPIP_RAND()` (`sys.c:dpip_rand`, a per-lcore getrandom(2) buffer):
  unpredictable rather than clock-driven, the property RFC 6528 asks for (TODO).
- **Met** — RFC 1122 4.2.2.10 / MUST-10 support simultaneous open.
  `tcp_in.c:tcp_process` SYN-SENT answers a bare SYN with SYN-ACK, SYN-RECEIVED completes on the
  peer's SYN-ACK; the bare SYN sets the send window and the SYN-ACK's is read unscaled;
  `test_tcp_simultaneous_open`, `test_tcp_simultaneous_open_window`.
- **Met** — RFC 1122 4.2.2.11 / MUST-11 SYN-RCVD remembers passive vs active open.
  accepted pcb is distinct from the listener; RST in SYN-RCVD frees only the new pcb (`tcp_input`
  TF_RESET path).
- **Met** — RFC 1122 4.2.2.12 / RFC 9293 3.5.3 RST validation: in SYN-SENT by the ACK bit and an ACK
  of the SYN, by SEQ elsewhere (exact → reset, in-window → challenge ACK).
  `tcp_process`; `test_tcp.c::test_tcp_rst_from_peer`, `test_tcp_syn_sent_rst`;
  `tests/test_tcp.py::test_client_abort_mid_transfer`.
- **Met** — RFC 9293 3.10.7.1 RST for a segment with no connection:
  `<SEQ=0><ACK=SEG.SEQ+SEG.LEN><RST,ACK>` if ACK off, `<SEQ=SEG.ACK><RST>` if ACK on; never a RST to
  a RST.
  `tcp_out.c:tcp_rst_common` takes the answered segment's flags: `<SEQ=SEG.ACK><RST>` after an ACK,
  `<SEQ=0><ACK=SEG.SEQ+SEG.LEN><RST,ACK>` otherwise; never answers a RST;
  `test_tcp_syn_to_closed_port_gets_rst`, `test_tcp_syn_rcvd_bad_ack_gets_rst`.
- **Met** — RFC 9293 3.10.7.2 LISTEN: ignore RST, RST an ACK, answer SYN.
  `tcp_in.c:tcp_listen_input`; `test_tcp.c::test_tcp_passive_open`.
- **Met** — RFC 1122 4.2.2.13 / MUST-12 inform the application of an aborted connection.
  `TCP_EVENT_ERR` with ERR_RST / ERR_ABRT / ERR_CLSD (`tcp_input`, `tcp_slowtmr`); a pcb shut for
  sending only is still the application's, and is told with ERR_CLSD when the stack frees it from
  LAST-ACK or TIME-WAIT (`tcp_abandon`); `test_tcp_timewait_owner_told`.
- **Deviates** — RFC 1122 4.2.2.13 / MUST-13 linger in TIME-WAIT for 2×MSL.
  2 × `TCP_MSL` (60 s) = 120 s from entering it, common practice (TODO); `test_tcp_active_close`.
- **Met** — RFC 1122 4.2.2.13 MAY accept a new SYN in TIME-WAIT, with an ISN above the old
  connection's (RFC 6191: or a newer timestamp).
  `tcp_in.c:tcp_timewait_reopen`, taken only when a listener takes the SYN (otherwise TIME-WAIT
  stays and answers it); the new ISN is the old snd_nxt + 65537, as Linux; an old duplicate still
  gets the old connection's ACK; `test_tcp_timewait_reopen`.
- **Met** — RFC 1122 4.2.2.15 / MUST-19 slow start, congestion avoidance, exponential RTO backoff.
  `tcp_receive` (RFC 3465 byte counting), `tcp_slowtmr` doubles the RTO at each timeout (up to 128
  times the estimate), `tcp_rexmit_fast`; `test_tcp.c::test_tcp_retransmit_on_rto`;
  `tests/test_netem.py` loss cases.
- **Met** — RFC 1122 4.2.3.1 / MUST-18 Jacobson RTO estimation with Karn's algorithm.
  RFC 6298 in microseconds from every ACK (`tcp.c:tcp_rtt_sample`, `tcp_rto_ticks`): G is the 500 ms
  timer tick, the RTO at least 1 s; Karn per segment (`TF_SEG_REXMIT`, set only by a send that
  left); the handshake gives the first sample on both sides, the SYN's round trip on an active open;
  the RTO stays backed off until an ACK brings a sample (RFC 6298 5), the handshake's backoff ending
  with it (5.7); `test_tcp_handshake_rtt_sample`, `test_tcp_send_and_ack`,
  `test_tcp_retransmit_on_rto`, `test_tcp_rto_backoff_until_sample`,
  `test_tcp_failed_send_not_recorded`.
- **Met** — RFC 1122 4.2.2.16 / MUST-34 robust against a shrinking window.
  `tcp_receive` window update; `tcp_out.c:tcp_empty_seqno` clamps to the right edge;
  `test_tcp.c::test_tcp_ack_seqno_within_peer_window`.
- **Met** — RFC 1122 4.2.2.17 / MUST-35, MUST-36 probe a zero window.
  `tcp_slowtmr` persist timer, `tcp_out.c:tcp_zero_window_probe`;
  `test_tcp.c::test_tcp_zero_window_probe`.
- **Met** — RFC 1122 4.2.2.17 / MUST-37 never time out while the receiver keeps ACKing probes.
  `persist_probe` reset on every acceptable segment (`tcp_process`); abort only after `TCP_MAXRTX`
  unanswered probes.  A connection the application closed (FIN-WAIT-1, CLOSING, LAST-ACK) is reset 2
  × `TCP_MSL` after the close or after the last ACK that covered an MSS, as Linux bounds orphans
  (RFC 6429 allows it for resource management); `test_tcp_closed_persist_reset`,
  `test_tcp_closed_progress_not_reset`.
- **Met** — RFC 1122 4.2.2.18 / MUST-41, MUST-42 passive OPEN leaves other connections alone; LISTEN
  while the same port is in SYN-SENT/SYN-RCVD.
  `tcp_bind` / `tcp_listen`; same-port case with `SOF_REUSEADDR`.
- **Met** — RFC 1122 4.2.3.7 / MUST-43, MUST-44 local IP parameter; ask IP for a source address.
  `tcp_bind`; `tcp_connect` → `ip_netif_get_local_ip`.
- **Met** — RFC 1122 4.2.3.14 / MUST-46 reject OPEN to a broadcast/multicast address.
  `tcp.c:tcp_connect` returns ERR_VAL; `test_tcp_connect_rules`.
- **Met** — RFC 1122 4.2.3.10 / MUST-57 silently discard segments to a broadcast/multicast address.
  `tcp_in.c:tcp_input`.
- **Met** — MUST-63 ignore a SYN with an invalid source address.
  the IP layer drops zero, loopback (`::1` too), broadcast (limited, and directed on any netif) and
  multicast sources.
- **Met** — RFC 1122 4.2.2.20 / MUST-58, MUST-59 process all queued segments before ACKing.
  `tcp_receive` drains `ooseq` before `tcp_ack`; a segment that fills a gap or part of one is
  acknowledged at once (RFC 5681 4.2); `test_tcp.c::test_tcp_receive_out_of_order`,
  `test_tcp_gap_fill_acked_at_once`.
- **Met** — RFC 1122 4.2.3.2 / MUST-40 delayed ACK less than 0.5 s.
  `TF_ACK_DELAY` flushed by `tcp_fasttmr`, which `tcp_tmr` runs every `TCP_TMR_INTERVAL` (250 ms),
  and which retries a delayed ACK that found no mbuf; a pending ACK is not held back by Nagle or
  pacing (`test_tcp_ack_past_nagle`, `test_tcp_ack_not_paced`).
- **Met** — RFC 1122 4.2.3.3 / MUST-39 receiver SWS avoidance.
  `tcp.c:tcp_update_rcv_ann_wnd` advertises only when the edge moves ≥ min(TCP_WND/2, MSS);
  `test_tcp.c::test_tcp_receive_window_closes_and_reopens`.
- **Met** — RFC 1122 4.2.3.4 / MUST-38 sender SWS avoidance.
  Nagle test in `tcp_out.c:tcp_output` (`tcp_do_output_nagle`: a segment is full at
  `tcp_write_mss()`, its options counted, and a retransmission is never held) plus persist-timer
  split (`tcp_split_unsent_seg`, FIN and PSH staying on the remainder); nothing extra with
  `TF_NODELAY` (same as Linux); `test_tcp_nagle_full_segment_with_options`,
  `test_tcp_nagle_small_window`, `test_tcp_rto_not_held_by_nagle`,
  `test_tcp_persist_split_keeps_fin`.
- **Met** — RFC 1122 4.2.3.4 / MUST-17 application can disable Nagle.
  `tcp_nagle_disable()` (`tcp.h`); used by `example/http_server.c`.
- **Met** — RFC 1122 4.2.2.19 / MUST-49, MUST-48 TTL and DSCP configurable.
  `tcp_pcb.ttl`, `tcp_pcb.tos`.
- **Met** — RFC 1122 4.2.3.5 / MUST-20 R2 handling for data segments.
  `tcp_slowtmr`, `TCP_MAXRTX` 12 (tens of minutes with backoff, well above the 100 s floor); the
  handshake's resends spend none of it nor back off the first data RTO (`tcp_process`, as Linux);
  `test_tcp.c::test_tcp_max_retransmissions_abort`, `test_tcp_handshake_rto_keeps_slow_start`.
- **Not met** — MUST-20(a) negative advice to IP at R1.
  no dead-gateway machinery to advise: single gateway by design (TODO).
- **Not met** — MUST-21 application can set R2 per connection.
  `TCP_MAXRTX` / `TCP_SYNMAXRTX` are compile-time; no per-connection R2 (TODO).
- **Met** — MUST-23 R2 for a SYN allows retransmission for at least 3 minutes.
  `TCP_SYNMAXRTX` 6 with the RTO doubling in SYN-SENT, about 190 s; an unacceptable ACK is answered
  with a RST and spends none of the retries, nor does a copy of the SYN in SYN-RECEIVED spend the
  SYN-ACK's; `test_tcp_connect_retries_three_minutes`, `test_tcp_syn_sent_bad_acks`,
  `test_tcp_syn_rcvd_dup_syns`.
- **Met** — RFC 1122 4.2.3.6 / MUST-24…29 keepalive: per-connection switch, default off, only when
  idle, interval configurable, default ≥ 2 h, tolerant of lost ACKs.
  `SOF_KEEPALIVE` (default clear), `keep_idle`/`keep_intvl`/`keep_cnt` per pcb (7200 s / 75 s / 9,
  `tcp_priv.h`), an interval under 500 ms counted as 500 ms (`tcp_set_keepalive`); `tcp_slowtmr`;
  `test_tcp.c::test_tcp_keepalive`, `test_tcp_shut_rd_keepalive`.
- **N/A** — RFC 1122 4.2.3.8 IP options in TCP.
  options not interpreted.
- **Met** — RFC 1122 4.2.3.9 / MUST-54 act on ICMP errors passed up, directed to the connection.
  a hard unreachable that quotes the SYN's sequence number aborts SYN-SENT (RFC 5927 4.1); soft
  errors, time exceeded and parameter problem are left to the timers (the RFC forbids aborting on
  them); quoted IPv6 addresses take the arrival netif's zone, so link-local connections match;
  `test_icmp_unreach_connect_*`, `test_icmp_unreach_link_local`.
- **Met** — MUST-55 silently discard Source Quench; MUST-56 MUST NOT abort on DUR codes 0, 1, 5.
  `icmp_input` drops SQ; `tcp_icmp_unreach` acts on hard codes only (test asserts the soft case).
- **Met** — RFC 1122 4.2.4.1 / MUST-47 error report mechanism to the application.
  `tcp_err()` callback.
- **Met** — MUST-66 process RST (and URG) even with a zero receive window.
  RST handled first in `tcp_process`, before window checks.
- **Met** — RFC 9293 3.10.7.4 segment acceptability: outside the receive window, or an ACK of what
  was never sent → ACK and drop; no ACK bit → drop; SYN-RCVD with a bad ACK → RST.
  `tcp_process` before any state is touched (window edges inclusive, as Linux's tcp_sequence(); a
  window update also needs SND.UNA ≤ SEG.ACK, `tcp_receive`); a pure ACK into a closed window draws
  no ACK; `test_tcp.c::test_tcp_unacceptable_segment`, `test_tcp_syn_rcvd_bad_ack_gets_rst`.
- **Met** — RFC 9293 3.10.7.4 / RFC 5961 SYN in a synchronized state → challenge ACK.
  `tcp_process`.
- **Met** — RFC 2018 SACK-Permitted only in SYN; SYN-ACK echoes it only if received; SACK blocks
  only when permitted; first block is the newest.
  `tcp_enqueue_flags`, `tcp_applyopt` (TF_SACK from a SYN only), `tcp_out.c:tcp_get_num_sacks`,
  `tcp_in.c:tcp_add_sack`.
- **Met** — RFC 2018 8 the receiver may renege: SACKed data is not discarded until cumulatively
  acknowledged; after an RTO retransmit from the left edge.
  SACKed segments stay queued until the cumulative ACK; an RTO resends the left edge first and, when
  the cumulative ACK stopped at a SACKed segment (reneging), clears the scoreboard and resends it
  all (`tcp_rack.c:tcp_rack_rto_lost`); `test_tcp_rto_reneging`.
- **Met** — RFC 5681 3.1 ssthresh after a timeout; held constant when the timer fires again for the
  same episode.
  `tcp_slowtmr` → `tcp_cc.c:tcp_cc_rto(pcb, first)`; a timeout in fast recovery continues that
  episode (ssthresh and the undo state stay, as Linux's tcp_enter_loss); a lost SYN or SYN-ACK
  leaves ssthresh alone (no congestion state before ESTABLISHED, as Linux), and so does the timer's
  retry of a send that failed locally with nothing in flight;
  `test_tcp_handshake_rto_keeps_slow_start`, `test_tcp_rto_in_recovery`,
  `test_tcp_rto_in_newreno_recovery`, `test_tcp_failed_send_no_congestion_response`.
- **Met** — RFC 7323 2.2/2.3 window scale: SYN only; SYN-ACK only if received; shift capped at 14;
  SYN window never scaled.
  `tcp_enqueue_flags`, `tcp_applyopt` (cap 14; a SYN in SYN-RECEIVED negotiates nothing,
  `test_tcp_syn_rcvd_keeps_options`), `tcp_output_segment` (`TF_SEG_OPTS_WND_SCALE`); a received
  SYN's window is read unscaled.
- **Met** — RFC 7323 2.4 window retraction: whatever an ACK announced is accepted.
  `tcp_out.c:tcp_wnd_field` rounds the scaled field up only while `rcv_wnd` has the room, so nothing
  announced is cut off, and the announced edge goes back (by less than one unit) only when a stalled
  reader leaves less than a unit; `test_tcp_scaled_window_edge`.
- **Met** — RFC 7323 3.2 once negotiated, TSopt in every non-RST segment; echo a recent TSval.
  `tcp_keepalive` and `tcp_zero_window_probe` add TSopt once negotiated, like data and ACK segments;
  `tcp_write` refuses data in SYN-SENT, before the SYN-ACK says so;
  `test_tcp_syn_sent_refuses_data`.
- **N/A** — RFC 7323 5.3 PAWS (its MUSTs apply when PAWS is used; RFC 7323 does not require it).
  not implemented; timestamps are recorded and echoed (`ts_recent`), and used for the TIME-WAIT
  reopen test.

## IPv6 — RFC 8200

- **Met** — RFC 8200 §3 version 6 check; payload length against the frame; trim.
  `ip6.c:ip6_input`; `tests/test_robustness.py::test_random_ipv6_payloads`.
- **Met** — RFC 8200 §4 Hop-by-Hop only directly after the base header (else Parameter Problem code
  1).
  `ip6_input` ("only valid as a first option").
- **Met** — RFC 8200 §4.2 unrecognised option action bits (skip / discard / PP / PP unless
  multicast).
  `ip6.c:ip6_options_drop`, one walker for Hop-by-Hop and Destination Options; no option is
  implemented, so Jumbo and Home Address act by their bits too;
  `test_icmp.c::test_icmp6_extension_headers`.
- **Met** — RFC 8200 §4.4 Routing header: Segments Left 0 ignored; unknown type with Segments Left >
  0 → PP code 0.
  `ip6_input` routing case: no type is implemented, so any with Segments Left > 0 draws PP code 0
  pointing at the type; `test_icmp6_extension_headers`.
- **Met** — RFC 8200 §4 unknown Next Header → Parameter Problem code 1 unless multicast/ICMPv6.
  `ip6_input` default dispatch; `icmp6_send_response` stays quiet for a multicast destination.
- **Met** — RFC 8200 §4.5 reassembly: identification/offset, M set → payload multiple of 8 else PP.
  `ip6_input` fragment case, `ip_frag.c:ip6_reass`; `test_ip_frag.c::test_ip6_reassemble`;
  `tests/test_icmp.py::test_ping_payload[v6-8-fragments]`.
- **N/A** — RFC 8200 §4.5 fragment header preceded by other per-fragment headers.
  DPDK reassembly limit, documented (README Limits); such fragments are dropped.
- **Met** — RFC 8200 §4.5 reassembly abandoned within 60 s.
  `IP_REASS_MAXAGE` 15 s (`opt.h`).
- **Met** — RFC 8200 §4.5 / RFC 5722 overlapping fragments discarded; reassembled length limit.
  `librte_ip_frag` discards a datagram with overlapping fragments, IPv4 and IPv6;
  `test_overlapping_fragments`.
- **Met** — RFC 8200 §5 accept a reassembled packet of 1500 B; link MTU ≥ 1280.
  8 × 1448 B; `netif->mtu` 1500.
- **Met** — RFC 8200 §5 source fragmentation when larger than the path MTU.
  `ip6.c:ip6_output_if_src` fragments to `nd6_get_destination_mtu()`;
  `test_icmp.c::test_icmp6_packet_too_big`.
- **Met** — RFC 8201 4, 5.3 Packet Too Big: lower the path MTU, never below 1280, never raise it;
  try a larger one again after at least 5 minutes.
  `nd6.c:nd6_input`: a PTB below 1280 or not below the current estimate is ignored; the estimate
  holds while below the link's MTU (`nd6_get_destination_mtu`) and goes back to the link's after
  `DPIP_ND6_PMTU_INCREASE_TIME` (10 min, `nd6_tmr`), so a forged message cannot pin it; it lowers
  every cached route to its destination (one per netif), each against its own link's MTU;
  `test_icmp6_packet_too_big`, `test_vlan_nd6_destination_per_link`.
- **Met** — RFC 8200 §8.1 UDP checksum mandatory; zero checksum discarded.
  `udp.c` (UDP table).

## ICMPv6 — RFC 4443

- **Met** — RFC 4443 2.4(b) discard informational messages of unknown type.
  `icmp6.c:icmp6_input` default.
- **Met** — RFC 4443 2.4(a)(d) pass error messages (incl. unknown error types) to the upper layer
  selected by the quoted packet.
  every ICMPv6 type below 128, known or not, is handed to the transport of the quoted packet, its
  addresses zoned to the arrival netif (`icmp6_input`); `test_icmp_unreach_udp_ipv6`,
  `test_icmp_unreach_link_local`.
- **Met** — RFC 4443 2.4(c) error quotes as much of the invoking packet as fits the minimum MTU.
  `icmp6.c:icmp6_send_response` quotes at most `IP6_MIN_MTU_LENGTH` − 40 − 8 bytes.
- **Met** — RFC 4443 2.4(e) MUST NOT originate errors for: ICMPv6 errors, redirects, multicast
  destinations (except PTB / PP code 2), link-layer multicast/broadcast, non-unique sources.
  `icmp6_send_response`, for every error: nothing about a link-layer broadcast or multicast or a
  packet to a multicast address (PTB and PP code 2 excepted), nothing to `::` or a multicast source;
  `ip6_forward` and the reassembly timeout (`ip_frag.c`) skip ICMPv6 errors; no echo reply to `::`;
  `test_forward_errors_about_errors`, `test_icmp6_no_error_for_multicast_destination`,
  `test_icmp6_echo_from_unspecified`.
- **Met** — RFC 4443 2.4(f) rate-limit originated error messages.
  the shared limiter `ip_icmp_error_allowed`.
- **Met** — RFC 4443 4.2 Echo responder; reply source = request destination (unicast) or a unicast
  address of the node (multicast); data returned; reply passed to the originating process.
  `icmp6_input` EREQ; `raw_input`; `test_icmp.c::test_icmp_echo_ipv6`;
  `tests/test_icmp.py::test_ping[v6]`.
- **Met** — RFC 4443 2.3 / RFC 4861 7.1 ICMPv6 checksum verified.
  `icmp6_input` always verifies, before ND sees the message.

## Neighbor Discovery — RFC 4861 (and RFC 4862 note)

- **Met** — RFC 4861 §4 ND messages are sent with Hop Limit 255.
  `ND6_HOPLIM` 255 in `nd6.c:nd6_send`, the one builder of NS, NA and RS.
- **Met** — RFC 4861 7.1.1 NS validation: hop limit 255, checksum, code 0, length ≥ 24, target not
  multicast, option length > 0, unspecified source → solicited-node destination and no SLLAO.
  `nd6_input` NS (the checksum checked by `icmp6_input`): hop limit, code, length, target, every
  option's length (`nd6_lladdr_opt`, options in any order), and from `::` a solicited-node
  destination without SLLAO; only a multicast NS must carry an SLLAO (a unicast one without is
  answered); a DAD probe with a Nonce is defended; `test_icmp6_neighbor_solicitation`.
- **Met** — RFC 4861 7.1.2 NA validation: hop limit, checksum, code, length, target not multicast, S
  flag zero when destination multicast, option length > 0.
  `nd6_input` NA: as NS (every option's length checked before anything is processed), plus a
  solicited advertisement to a multicast destination is rejected.
- **Met** — RFC 4861 7.2.5 NA processing: no entry → ignored; INCOMPLETE takes the address (none
  given: discarded); Override clear and another address → REACHABLE becomes STALE, nothing else;
  otherwise the address is updated (STALE), a Solicited one makes it REACHABLE; IsRouter follows the
  R flag.
  `nd6_input` NA, by the entry's state and the flags wherever it was sent; a default router
  advertising R=0 leaves the list and its destinations choose again (`nd6_router_gone`);
  `test_icmp6_neighbor_advertisement`, `test_icmp6_router_becomes_host`.
- **Met** — RFC 6980 5 NS, NA, RA and Redirect carrying a Fragment header are silently ignored.
  `icmp6.c:icmp6_input` drops them (an RS is never processed) (`current_ip6_fragmented`, set by
  `ip6_input`); `test_icmp6_nd_fragmented_ignored`.
- **Met** — RFC 4861 6.1.2 RA validation: link-local source, hop limit 255, checksum, code 0, length
  ≥ 16, option length > 0.
  `nd6_input` RA branch: source, hop limit, code and length (the checksum checked by `icmp6_input`);
  a zero-length, overrunning or truncated option discards the whole advertisement before any of it
  applies (`lenerr_drop_free_return`); `test_icmp6_slaac`.
- **Met** — RFC 4861 8.1 Redirect validation incl. source = current first-hop router, target
  link-local or = destination.
  `nd6_input` Redirect: link-local source, hop limit, code, length, option lengths, destination not
  multicast; accepted only from the destination's current first hop on the link it arrived on, to a
  link-local router or the destination itself; `test_icmp6_redirect`,
  `test_vlan_nd6_redirect_other_link`.
- **Met** — RFC 4861 8.2 a router MUST NOT update its routing tables upon receipt of a Redirect.
  `nd6_input` Redirect: ignored while `ip_forwarding()`;
  `test_icmp6_redirect_router_and_moved_target`.
- **Met** — RFC 4861 8.3 Redirect processing: the destination's next hop becomes the target; a
  Target LLAO creates the target's entry or, when it differs from the cached address, replaces it,
  STALE.
  `nd6_input` Redirect (a new entry starts in DELAY, a packet for it being on its way);
  `test_icmp6_redirect`, `test_icmp6_redirect_router_and_moved_target`.
- **Met** — RFC 4861 7.2.4 solicited NA: Target LLAO when solicited via multicast; S=1 unicast to
  the solicitor / S=0 to all-nodes for an unspecified source; R flag per role.
  `nd6_send_na`: Target LLAO always, S and O unicast to the solicitor (a unicast NS without SLLAO
  too), O to all-nodes for a probe from `::`, R while forwarding;
  `test_icmp6_neighbor_solicitation`.
- **Met** — RFC 4861 7.2.2 address resolution by multicast NS to the solicited-node group with
  SLLAO.
  `nd6.c:nd6_send_ns` (source: our address in the target's /64, else any of ours by source
  selection), `nd6_get_next_hop_entry`; `test_icmp6_solicitations_sent`; IPv6 TCP/UDP unit and
  integration suites.
- **Met** — RFC 4861 7.3 NUD state machine and constants (REACHABLE_TIME, RETRANS_TIMER,
  DELAY_FIRST_PROBE, MAX_MULTICAST_SOLICIT).
  `opt.h` DPIP_ND6_* constants, RETRANS_TIMER the 1 s `nd6_tmr` tick (an RA's Retrans Timer is
  ignored, a SHOULD); `nd6_reachability_hint` from TCP; a router whose unicast probes go unanswered
  is resolved again by multicast, not freed, and its destinations go to another listed router
  (7.3.3); an RA's Reachable Time above an hour is ignored (6.2.1), and the value is the instance's,
  not a link's; `test_icmp6_router_reresolved`, `test_icmp6_router_failover`,
  `test_icmp6_reachable_time_bounded`.
- **Met** — RFC 4861 6.3.4 RA processing: default router list with lifetime, on-link prefixes, MTU
  option.
  `nd6_input` RA branch (`default_router_list`, `prefix_list`, `mtu_option`): a Router Lifetime of 0
  lists no new router; the MTU option sets the link's (up to `netif->mtu`), which cached
  destinations follow; a learned or changed SLLAO sets the cached address and leaves the router
  STALE (only a solicited NA shows reachability), and what waited for the address is sent; unknown
  options of any length are skipped, in a chained RA too; `test_icmp6_router_mtu`,
  `test_icmp6_router_lifetime_zero`, `test_icmp6_neighbor_lladdr_change`,
  `test_icmp6_queue_sent_when_resolved`, `test_icmp6_router_long_option`, `test_icmp6_slaac`.
- **Deviates** — RFC 4862 5.4 DAD before assigning a unicast address (outside the requested list;
  noted because the stack implements it).
  static addresses are preferred at once without DAD (`netif_add_ip6_address`), as `ip addr add ...
  nodad` does; the link-local and SLAAC addresses run DAD, a simultaneous probe included (TODO);
  `test_icmp6_static_address_preferred`, `test_icmp6_dad_simultaneous`.

## IPv6 addressing — RFC 4291

- **Met** — RFC 4291 2.5.2 unspecified address never a destination; packets from `::` never
  forwarded.
  `ip6_output_if_src` refuses `::`; `ip6_input` drops `::` sources except to a solicited-node group;
  `ip6_forward` drops packets from or to `::`; `test_icmp6_echo_from_unspecified`,
  `test_forward_unspecified_destination`.
- **Met** — RFC 4291 2.5.3 loopback never forwarded; packet with destination `::1` received on an
  interface dropped.
  `ip6.c:ip6_input` drops a packet from or to `::1`; `ip6_forward` drops;
  `test_icmp6_loopback_from_the_wire`.
- **Met** — RFC 4291 2.5.6 routers MUST NOT forward link-local source or destination.
  `ip6_forward` drops link-local source and destination; `test_forward_link_local_source`.
- **Met** — RFC 4291 2.7 multicast never a source; scope-0 destinations dropped; not forwarded
  beyond scope.
  `ip6_input` (multicast source dropped; only all-nodes and solicited-node accepted); multicast is
  never forwarded.
- **Met** — RFC 4291 2.8 required addresses: link-local per interface, all-nodes, solicited-node per
  unicast — stack.
  all-nodes and solicited-node (a tentative address's too, RFC 4862 5.4.2) accepted (`ip6_input`);
  `netif.c:netif_create_ip6_linklocal_address`; `test_icmp6_dad_simultaneous`.
- **Met** — RFC 4291 2.8 required link-local address — dpip_app.
  `netif_create_ip6_linklocal_address()` on each interface in `example/main.c`.

## ARP and link layer — RFC 826, RFC 1122 §2, RFC 3927, IEEE 802.1Q

- **Met** — RFC 826 reception: check hardware/protocol type and lengths; merge the sender mapping if
  present; add it when the target is us; reply to requests for our address.
  `etharp.c:etharp_input` (`ETHARP_FLAG_FIND_ONLY` / `ETHARP_FLAG_TRY_HARD`; the header must sit in
  the first segment); `test_etharp.c::test_etharp_resolve_queued_packet`,
  `test_etharp_split_header_dropped`; `tests/test_vlan.py::test_right_tag_answered`.
- **Met** — RFC 1812 3.3.2 an ARP sender hardware address that is a broadcast or multicast address
  is not believed.
  `etharp_input` drops such a packet, and one with a zero sender address (`etharp.proterr`); ND6
  does the same with a link-layer address option (`nd6_lladdr_opt`);
  `test_etharp_group_sender_hwaddr`, `test_icmp6_nd_down_and_group_lladdr`.
- **Met** — A netif that is administratively down claims no address and receives nothing.
  `etharp_input` neither answers nor learns while `!netif_is_up()`, and `ip4_input`/`ip6_input` drop
  what arrives on it, for another netif's address too; `test_etharp_netif_down`,
  `test_icmp6_nd_down_and_group_lladdr`, `test_ip_input_netif_down`.
- **Met** — RFC 826 request generation: broadcast, sender hardware/IP ours, target hardware zero.
  `etharp.c:etharp_request` / `etharp_raw`; `test_etharp_reply_and_unicast_refresh`.
- **Met** — RFC 826 reply unicast to the requester.
  `etharp_input` request branch; `test_etharp_reply_and_unicast_refresh`.
- **Met** — RFC 1122 2.3.2.1 flush out-of-date cache entries.
  `ARP_MAXAGE` 300 s, `etharp.c:etharp_tmr`; `test_etharp.c::test_etharp_table_fill_and_expire`.
- **Met** — RFC 1122 2.3.2.1 prevent ARP flooding (≤ 1 request/s per destination).
  `etharp_tmr` re-requests a pending entry once per `ARP_TMR_INTERVAL` (1 s), gives up after
  `ARP_MAXPENDING` 5.
- **Met** — RFC 1122 2.3.3 RFC 894 encapsulation; no trailers; RFC 1112 multicast MAC mapping.
  `ethernet.c:ethernet_output`; `etharp_output` 01:00:5e mapping.
- **Met** — RFC 3927 2.7 MUST NOT indiscriminately answer ARP for 169.254/16.
  `etharp_input` replies only for the netif's own address.
- **Met** — IEEE 802.1Q tagged frames to the child netif by VID, tag stripped (or NIC-stripped);
  untagged frames rejected on a VLAN netif; tagged output (informative: no RFC MUST).
  `ethernet.c:ethernet_input` / `ethernet_output`; `test_vlan.c`; `tests/test_vlan.py`.

## RAW — RFC 1122 §3.4

- **Met** — RFC 1122 3.4 transport layer can use every IP mechanism and send ICMP messages.
  `raw.c:raw_new`/`raw_sendto` (HDRINCL supported by `ip4_output_if_src`); receive callback sees the
  IP header; `tests/test_raw.py::test_raw_echo`, `test_raw.c::test_raw_roundtrip_ipv4/ipv6`.

## TCP congestion control and loss recovery (not host requirements)

What the sender does, against the specification it follows: RACK-TLP (RFC
8985, a Proposed Standard that recommends itself over duplicate-ACK counting),
the window algorithms, and the drafts BBR v1 is defined by.  Met here means
the specification is followed as written, with the noted exceptions.

- **Met** — RFC 8985 6 RACK: with SACK, a segment is lost once one sent after it was delivered and
  RTT + reo_wnd passed; reo_wnd min_RTT/4 (≤ SRTT), 0 in fast or RTO recovery or with ≥ 3 SACKed
  until reordering is seen; a timer for the rest; reo_wnd grows a quarter of min_RTT per D-SACK
  round, back to one after 16 recoveries; on an RTO the first segment and those older than RTT +
  reo_wnd are lost, SACKed data is not resent.
  `tcp_rack.c`; SACK blocks are marked after the cumulative ACK, so one ACK that does both is not
  reordering; losses the timer finds leave the window alone (Linux's tcp_rack_reo_timeout);
  `test_tcp_rack_reorder_window`, `test_tcp_sack_recovery`, `test_tcp_rack_dsack`,
  `test_tcp_rto_keeps_sack`, `test_tcp_rto_no_reo_wnd`, `test_tcp_sack_blocks_one_ack`,
  `test_tcp_rack_timer_in_recovery`.
- **Met** — RFC 8985 7 TLP: PTO 2·SRTT (+ a delayed ACK with one segment out), capped at the RTO's
  soonest expiry; new data if the window takes it, else the last segment; one probe at a time, then
  the RTO; no probe while SACKed data is outstanding or recovery is under way; the episode ends on
  its ACK, a D-SACK, a pure duplicate ACK or the start of fast recovery, with a congestion response
  if the probe repaired a loss.
  `tcp_rack.c:tcp_tlp_schedule`, `tlp_send_probe`, `tcp_tlp_process_ack`;
  `test_tcp_tail_loss_probe`, `test_tcp_tlp_yields_to_rack`, `test_tcp_tlp_long_rtt`,
  `test_tcp_tlp_not_cwnd_limited`.
- **Met** — RFC 8985 9.2 not combined with RFC 6675 loss detection; the congestion window bounds the
  bytes in flight (pipe).
  duplicate-ACK counting only without SACK (`tcp_receive`); `tcp_out.c:tcp_pipe`, `tcp_seg_fits`.
- **Met** — RFC 3042 limited transmit.
  follows from bounding the pipe, not the sequence span: each SACKed segment lets one new one go;
  `test_tcp_cc_*` (`lose_first_of_flight`).
- **Met** — RFC 6928 (Experimental) initial window of 10 segments, min(10 MSS, max(2 MSS, 14600));
  one segment after more than one SYN or SYN-ACK retransmission.
  `tcp_in.c:DPIP_TCP_CALC_INITIAL_CWND`, `TCP_INIT_CWND_SEGS` in `opt.h` (4 gives RFC 3390's);
  `tcp_process` at both transitions to ESTABLISHED, as Linux, before the accept callback and the
  congestion control see the handshake's ACK; `test_tcp_handshake_rto_keeps_slow_start`,
  `test_tcp_handshake_data_paced`.
- **Met** — RFC 7661 the window grows only while the sender uses it.
  `tcp_output` records `cwnd_limited` (full, or half full in slow start); reno and cubic grow only
  then; `test_tcp_cc_app_limited`.
- **Met** — RFC 9438 CUBIC: W_cubic with C 0.4, beta 0.7, K; Reno-friendly region with alpha
  3(1-beta)/(1+beta) up to cwnd_prior, then 1; target clamped to 1.5 cwnd; fast convergence; after
  an RTO, K 0 from the first congestion avoidance stage.
  `tcp_cubic.c`; `test_tcp_cc_cubic_loss`; HyStart++ below; the epoch moves by idle time (5.8).
- **Met** — RFC 9406 HyStart++: rounds by SND.NXT, 8 RTT samples, RttThresh clamp(lastRoundMinRTT/8,
  4, 16 ms), CSS at a quarter growth for 5 rounds, back to slow start if the RTT falls below the CSS
  baseline; initial slow start only.
  `tcp_cc.c:tcp_hystart`, `tcp_cc_slow_start`; `test_tcp_hystart`.  L stays RFC 3465's 2 SMSS, paced
  or not.
- **Met** — RFC 9937 PRR in recovery: proportional above ssthresh, slow start reduction bound below
  it (SSRB on an ACK that advances with no new loss, CRB otherwise); cwnd ssthresh at the end.
  `tcp_cc.c:tcp_cc_enter_recovery`, `tcp_prr_ack` (nothing on an event that delivered nothing;
  RecoverFS by section 6.1, without what was SACKed before the episode), `tcp_cc_recovery_end`;
  `test_tcp_prr`, `test_tcp_prr_recover_fs`, `test_tcp_prr_recover_fs_timer`.  SACK recovery only;
  without SACK NewReno inflation stays.
- **Met** — RFC 3708 (Experimental) spurious retransmissions found by D-SACK; undo the congestion
  response.
  `tcp_cc.c:tcp_cc_undo_arm`, `tcp_cc_dsack`: a loss episode (SACK recovery or the first RTO; an RTO
  in recovery continues it) counts its resends; a D-SACK (the first block, RFC 2883 4) below the
  cumulative ACK within the range they covered takes one off; none left brings cwnd and ssthresh
  back (cubic its curve, bbr its window); D-SACKs are awaited until a round after the episode;
  `test_tcp_undo_spurious`, `test_tcp_no_undo_on_loss`.
- **Met** — draft-cheng-iccrg-delivery-rate-estimation: per-segment snapshot at send, the newest
  delivered segment's interval (max of send and ACK elapsed), samples below min_RTT dropped,
  app-limited marking.
  `tcp_rate.c`; `test_tcp_rate_sample`.
- **Met** — draft-cardwell-iccrg-bbr-congestion-control (BBR v1): STARTUP/DRAIN/PROBE_BW/PROBE_RTT,
  10-round max bandwidth, 10 s min RTT, gain cycle, packet conservation in recovery, idle restart.
  `tcp_bbr.c`; the bandwidth filter ages when it takes a sample, as Linux's, so application-limited
  rounds do not empty it; the window comes back after recovery, a probe-repaired loss and an RTO
  episode; `test_tcp_bbr`, `test_tcp_bbr_window_back`, `test_tcp_bbr_rack_timer_in_recovery`,
  `test_tcp_bbr_keeps_bw_app_limited`, the stress tests under `DPIP_TCP_CC=bbr`.  Linux's later
  lt_bw and extra_acked are not there (TODO).
