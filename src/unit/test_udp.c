/* SPDX-License-Identifier: BSD-3-Clause
 * UDP: PCB API plus receive/transmit round trips over IPv4 and IPv6.
 */
#include "test.h"
#include "harness.h"

#include <rte_udp.h>

#include "dpip/udp.h"

#define LOCAL_PORT  1234
#define PEER_PORT   5678

static struct test_netif tn;
static ip_addr_t peer4, peer6;

static struct {
	int calls;
	u16_t len;
	u16_t port;
	ip_addr_t from, to;
	char data[64];
} rx;

static void recv_cb(void *arg, struct udp_pcb *pcb, struct rte_mbuf *p,
		    const ip_addr_t *addr, u16_t port)
{
	(void)arg; (void)pcb;
	if (p == NULL)
		return;	/* ICMP error, not for these tests */
	rx.calls++;
	rx.len = rte_pktmbuf_pkt_len(p);
	rx.port = port;
	rx.from = *addr;
	rx.to = *ip_current_dest_addr(ip_current_input());	/* the address it came to */
	pbuf_copy_partial(p, rx.data, sizeof(rx.data), 0);
	rte_pktmbuf_free(p);
}

static void test_udp_bind_connect(void)
{
	struct udp_pcb *pcb = udp_new();
	ip_addr_t any;

	TEST_ASSERT(pcb != NULL, "udp_new");
	TEST_ASSERT_EQ(pcb->local_port, 0, "fresh pcb unbound");
	ip_addr_set_any(0, &any);
	TEST_ASSERT_EQ(udp_bind(pcb, &any, 0), ERR_OK, "bind ephemeral");
	TEST_ASSERT(pcb->local_port != 0, "ephemeral port assigned");
	udp_remove(pcb);

	pcb = udp_new();
	TEST_ASSERT_EQ(udp_bind(pcb, &any, LOCAL_PORT), ERR_OK, "bind");
	TEST_ASSERT_EQ(pcb->local_port, LOCAL_PORT, "bound port");
	udp_bind_netif(pcb, &tn.netif);
	TEST_ASSERT_EQ(udp_connect(pcb, &peer4, PEER_PORT), ERR_OK, "connect");
	TEST_ASSERT(pcb->flags & UDP_FLAGS_CONNECTED, "connected flag");
	TEST_ASSERT_EQ(pcb->remote_port, PEER_PORT, "remote port");
	udp_disconnect(pcb);
	TEST_ASSERT(!(pcb->flags & UDP_FLAGS_CONNECTED), "disconnected");
	TEST_ASSERT_EQ(pcb->remote_port, 0, "remote port cleared");
	TEST_ASSERT_EQ(pcb->netif_idx, netif_get_index(&tn.netif), "netif binding kept");
	udp_remove(pcb);
}

static void test_udp_bind_in_use(void)
{
	struct udp_pcb *a = udp_new(), *b = udp_new();
	ip_addr_t any;

	ip_addr_set_any(0, &any);
	TEST_ASSERT_EQ(udp_bind(a, &any, LOCAL_PORT), ERR_OK, "first bind");
	TEST_ASSERT_EQ(udp_bind(b, &any, LOCAL_PORT), ERR_USE, "second bind rejected");
	udp_remove(a);
	udp_remove(b);
}

static void test_udp_ephemeral_ports(void)
{
	struct udp_pcb *pcbs[4];
	u16_t port[4];
	ip_addr_t any;
	int i, j, sequential = 1;

	ip_addr_set_any(0, &any);
	for (i = 0; i < 4; i++) {
		pcbs[i] = udp_new();
		TEST_ASSERT_EQ(udp_bind(pcbs[i], &any, 0), ERR_OK, "bind ephemeral");
		port[i] = pcbs[i]->local_port;
	}
	for (i = 0; i < 4; i++)
		udp_remove(pcbs[i]);
	for (i = 0; i < 4; i++) {
		TEST_ASSERT(port[i] >= 0xc000, "port in the dynamic range");
		for (j = 0; j < i; j++)
			TEST_ASSERT(port[i] != port[j], "ports differ");
		if (i > 0 && port[i] != port[i - 1] + 1)
			sequential = 0;
	}
	/* RFC 6056 Alg. 1; a random search start yields this run with p ~ 24 / 16384^3 */
	TEST_ASSERT(!sequential, "each bind starts at a random port");
}

static void test_udp_alloc_failure(void)
{
	struct udp_pcb *pcbs[4];
	int i;

	unit_alloc_limit = unit_alloc_outstanding + 4;
	for (i = 0; i < 4; i++) {
		pcbs[i] = udp_new();
		TEST_ASSERT(pcbs[i] != NULL, "udp_new within limit");
	}
	TEST_ASSERT(udp_new() == NULL, "udp_new fails at limit");
	unit_alloc_limit = 0;
	for (i = 0; i < 4; i++)
		udp_remove(pcbs[i]);
	pcbs[0] = udp_new();
	TEST_ASSERT(pcbs[0] != NULL, "udp_new after recovery");
	udp_remove(pcbs[0]);
}

/* Receive from peer, reply to it, over whichever IP version peer is. */
static void roundtrip(const ip_addr_t *peer, const ip_addr_t *local)
{
	struct udp_pcb *pcb = udp_new_ip_type(IPADDR_TYPE_ANY);
	struct rte_mbuf *p, *m;
	unsigned before = harness_mbufs_in_use();
	u16_t hlen = IP_IS_V6(peer) ? IP6_HLEN : IP_HLEN;

	TEST_ASSERT_EQ(udp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT), ERR_OK, "bind");
	udp_recv(pcb, recv_cb, NULL);
	memset(&rx, 0, sizeof(rx));

	test_ip_input(&tn, test_udp_packet(peer, PEER_PORT, local, LOCAL_PORT, "hello udp", 9));
	TEST_ASSERT_EQ(rx.calls, 1, "recv callback called");
	TEST_ASSERT_EQ(rx.len, 9, "payload length");
	TEST_ASSERT_EQ(rx.port, PEER_PORT, "source port");
	TEST_ASSERT(ip_addr_eq(&rx.from, peer), "source address");
	TEST_ASSERT(ip_addr_eq(&rx.to, local), "destination address seen by the callback");
	TEST_ASSERT(ip_current_input() == NULL, "nothing current outside a callback");
	TEST_ASSERT(memcmp(rx.data, "hello udp", 9) == 0, "payload");

	if (!IP_IS_V6(peer)) {
		/* the subnet's directed broadcast is for us too */
		ip_addr_t bcast;

		test_ipaddr(&bcast, "192.168.1.255");
		test_ip_input(&tn, test_udp_packet(peer, PEER_PORT, &bcast, LOCAL_PORT, "bcast", 5));
		TEST_ASSERT_EQ(rx.calls, 2, "subnet broadcast delivered");
		TEST_ASSERT(ip_addr_eq(&rx.to, &bcast), "and known to be a broadcast");
		rx.calls = 1;
	}

	/* nobody listens on this port: dropped, no callback */
	test_ip_input(&tn, test_udp_packet(peer, PEER_PORT, local, LOCAL_PORT + 1, "x", 1));
	TEST_ASSERT_EQ(rx.calls, 1, "unbound port not delivered");

	/* a bad checksum is dropped too */
	p = test_udp_packet(peer, PEER_PORT, local, LOCAL_PORT, "corrupt", 7);
	rte_pktmbuf_mtod_offset(p, u8_t *, hlen + UDP_HLEN)[0] ^= 0xff;
	test_ip_input(&tn, p);
	TEST_ASSERT_EQ(rx.calls, 1, "bad checksum not delivered");

	/* RX offload: the device's verdict replaces the software check */
	p = test_udp_packet(peer, PEER_PORT, local, LOCAL_PORT, "trusted", 7);
	rte_pktmbuf_mtod_offset(p, u8_t *, hlen + UDP_HLEN)[0] ^= 0xff;
	p->ol_flags |= RTE_MBUF_F_RX_L4_CKSUM_GOOD | RTE_MBUF_F_RX_IP_CKSUM_GOOD;
	if (!IP_IS_V6(peer))
		rte_pktmbuf_mtod(p, struct rte_ipv4_hdr *)->hdr_checksum ^= 0xffff;
	test_ip_input(&tn, p);
	TEST_ASSERT_EQ(rx.calls, 2, "checksums the device verified not redone");
	p = test_udp_packet(peer, PEER_PORT, local, LOCAL_PORT, "refused", 7);
	p->ol_flags |= RTE_MBUF_F_RX_L4_CKSUM_BAD;
	test_ip_input(&tn, p);
	TEST_ASSERT_EQ(rx.calls, 2, "a checksum the device found bad dropped");
	if (!IP_IS_V6(peer)) {
		p = test_udp_packet(peer, PEER_PORT, local, LOCAL_PORT, "refused", 7);
		p->ol_flags |= RTE_MBUF_F_RX_IP_CKSUM_BAD;
		test_ip_input(&tn, p);
		TEST_ASSERT_EQ(rx.calls, 2, "a bad IPv4 header checksum too");
	}
	rx.calls = 1;

	/* a zero checksum: no checksum over IPv4, invalid over IPv6 */
	p = test_udp_packet(peer, PEER_PORT, local, LOCAL_PORT, "zero", 4);
	rte_pktmbuf_mtod_offset(p, struct udp_hdr *, hlen)->chksum = 0;
	test_ip_input(&tn, p);
	TEST_ASSERT_EQ(rx.calls, IP_IS_V6(peer) ? 1 : 2, "zero checksum handled per IP version");
	rx.calls = 1;

	/* the UDP length field rules: longer than the packet is dropped,
	   shorter trims the datagram */
	{
		struct udp_hdr *uh;

		p = test_udp_packet(peer, PEER_PORT, local, LOCAL_PORT, "truncated", 9);
		uh = rte_pktmbuf_mtod_offset(p, struct udp_hdr *, hlen);
		uh->len = rte_cpu_to_be_16(UDP_HLEN + 100);
		uh->chksum = 0;
		uh->chksum = test_transport_cksum(p, IP_PROTO_UDP, UDP_HLEN + 9, peer, local);
		test_ip_input(&tn, p);
		TEST_ASSERT_EQ(rx.calls, 1, "length beyond the packet dropped");

		/* four bytes past the end of the datagram, inside the IP packet */
		p = test_udp_packet(peer, PEER_PORT, local, LOCAL_PORT, "trunc", 5);
		memset(rte_pktmbuf_append(p, 4), 0xee, 4);
		if (IP_IS_V6(peer)) {
			struct rte_ipv6_hdr *iph = rte_pktmbuf_mtod(p, struct rte_ipv6_hdr *);

			iph->payload_len = rte_cpu_to_be_16(rte_be_to_cpu_16(iph->payload_len) + 4);
		} else {
			struct rte_ipv4_hdr *iph = rte_pktmbuf_mtod(p, struct rte_ipv4_hdr *);

			iph->total_length = rte_cpu_to_be_16(rte_be_to_cpu_16(iph->total_length) + 4);
			iph->hdr_checksum = 0;
			iph->hdr_checksum = rte_ipv4_cksum(iph);
		}
		test_ip_input(&tn, p);
		TEST_ASSERT_EQ(rx.calls, 2, "shorter length delivered");
		TEST_ASSERT_EQ(rx.len, 5, "trimmed to the UDP length");
		rx.calls = 1;
	}

	p = pbuf_alloc(5);
	memcpy(rte_pktmbuf_mtod(p, void *), "reply", 5);
	tn.capture = 1;
	TEST_ASSERT_EQ(udp_sendto(pcb, p, peer, PEER_PORT), ERR_OK, "sendto");
	rte_pktmbuf_free(p);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "datagram transmitted");
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(m), hlen + UDP_HLEN + 5, "ip+udp+payload");
	{
		struct udp_hdr *uh = rte_pktmbuf_mtod_offset(m, struct udp_hdr *, hlen);

		TEST_ASSERT_EQ(rte_be_to_cpu_16(uh->src), LOCAL_PORT, "src port");
		TEST_ASSERT_EQ(rte_be_to_cpu_16(uh->dest), PEER_PORT, "dst port");
		TEST_ASSERT(memcmp(uh + 1, "reply", 5) == 0, "reply payload");
		TEST_ASSERT_EQ(test_transport_cksum(m, IP_PROTO_UDP, UDP_HLEN + 5, local, peer),
			       0, "reply checksum");
	}
	rte_pktmbuf_free(m);

	/* a two-segment packet with room for the UDP header but not the IP
	   one (an mbuf attached to an external buffer may have none): the
	   headers go in an mbuf of their own, and the caller's reference and
	   length are intact afterwards */
	p = test_mbuf_chain("little room", 11);
	rte_pktmbuf_chain(p, test_mbuf_chain("!", 1));
	p->data_off = UDP_HLEN;
	memcpy(rte_pktmbuf_mtod(p, void *), "little room", 11);
	TEST_ASSERT_EQ(udp_sendto(pcb, p, peer, PEER_PORT), ERR_OK, "sendto, too little headroom");
	TEST_ASSERT_EQ(rte_mbuf_refcnt_read(p), 1, "caller's reference only");
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(p), 12, "caller's length intact");
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL && rte_pktmbuf_pkt_len(m) == hlen + UDP_HLEN + 12u, "sent whole");
	TEST_ASSERT_EQ(test_transport_cksum(m, IP_PROTO_UDP, UDP_HLEN + 12, local, peer),
		       0, "checksum over both segments");
	rte_pktmbuf_free(m);
	rte_pktmbuf_free(p);

	/* a clone shares p's buffer (and headroom): refused before the
	   header is written into p's data too */
	p = pbuf_alloc(5);
	memcpy(rte_pktmbuf_mtod(p, void *), "clone", 5);
	m = rte_pktmbuf_clone(p, dpip_pktmbuf_pool);
	TEST_ASSERT(m != NULL, "clone");
	TEST_ASSERT_EQ(udp_sendto(pcb, m, peer, PEER_PORT), ERR_VAL, "clone refused");
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "nothing sent");
	rte_pktmbuf_free(m);
	rte_pktmbuf_free(p);
	tn.capture = 0;

	udp_remove(pcb);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* Bind and connect zone an unzoned link-local address, as the IP layer
   zones the addresses it receives. */
static void test_udp_link_local(void)
{
	struct udp_pcb *pcb = udp_new_ip_type(IPADDR_TYPE_V6);
	struct udp_pcb *other = udp_new_ip_type(IPADDR_TYPE_V6);
	unsigned before = harness_mbufs_in_use();
	ip_addr_t ll, peer;
	s8_t idx;

	test_ipaddr(&ll, "fe80::1");
	test_ipaddr(&peer, "fe80::2");
	netif_add_ip6_address(&tn.netif, ip_2_ip6(&ll), &idx);
	TEST_ASSERT_EQ(udp_bind(pcb, &ll, LOCAL_PORT), ERR_OK, "bind the unzoned link-local");
	TEST_ASSERT_EQ(udp_bind(other, netif_ip_addr6(&tn.netif, idx), LOCAL_PORT), ERR_USE,
		       "the zoned one is the same address");
	TEST_ASSERT_EQ(udp_connect(pcb, &peer, PEER_PORT), ERR_OK, "connect the unzoned peer");
	udp_recv(pcb, recv_cb, NULL);
	memset(&rx, 0, sizeof(rx));
	tn.capture = 1;
	test_ip_input(&tn, test_udp_packet(&peer, PEER_PORT, &ll, LOCAL_PORT, "x", 1));
	TEST_ASSERT_EQ(rx.calls, 1, "the peer's datagram delivered");
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "no port unreachable");
	tn.capture = 0;

	udp_remove(other);
	udp_remove(pcb);
	netif_ip6_addr_set_state(&tn.netif, idx, IP6_ADDR_INVALID);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* The UDP checksum of a whole datagram, from scratch (0xffff for 0). */
static u16_t udp_cksum(const ip_addr_t *src, const ip_addr_t *dst,
		       const struct rte_udp_hdr *uh, const void *payload, u16_t len)
{
	struct rte_udp_hdr h = *uh;
	u32_t sum;
	u16_t c;

	h.dgram_cksum = 0;
	sum = rte_raw_cksum(&h, sizeof(h)) + rte_raw_cksum(payload, len);
	sum += rte_cpu_to_be_16(IP_PROTO_UDP) + rte_cpu_to_be_16(UDP_HLEN + len);
	if (IP_IS_V6(src))
		sum += rte_raw_cksum(ip_2_ip6(src)->addr, 16) +
		       rte_raw_cksum(ip_2_ip6(dst)->addr, 16);
	else
		sum += rte_raw_cksum(&ip_2_ip4(src)->addr, 4) +
		       rte_raw_cksum(&ip_2_ip4(dst)->addr, 4);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	c = (u16_t)~sum;
	return c ? c : 0xffff;
}

/* TX checksum offload: with the netif's GEN bits clear the datagram is
   marked for the device (flags, lengths, the pseudo-header sum in the
   checksum field); one that must be fragmented is summed in software. */
static void tx_offload(const ip_addr_t *peer, const ip_addr_t *local)
{
	static u8_t big[3000];
	struct udp_pcb *pcb = udp_new_ip_type(IPADDR_TYPE_ANY);
	u16_t hlen = IP_IS_V6(peer) ? IP6_HLEN : IP_HLEN;
	u16_t flags = tn.netif.chksum_flags;
	struct rte_mbuf *p, *m;
	struct rte_udp_hdr *uh;
	unsigned i;

	udp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT);
	tn.netif.chksum_flags &= ~(NETIF_CHECKSUM_GEN_IP | NETIF_CHECKSUM_GEN_UDP);
	tn.capture = 1;

	p = pbuf_alloc(5);
	memcpy(rte_pktmbuf_mtod(p, void *), "check", 5);
	TEST_ASSERT_EQ(udp_sendto(pcb, p, peer, PEER_PORT), ERR_OK, "sendto");
	rte_pktmbuf_free(p);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "sent");
	/* the capture is a copy: the flags are on the mbuf handed over */
	TEST_ASSERT_EQ(tn.last_ol_flags & RTE_MBUF_F_TX_L4_MASK, RTE_MBUF_F_TX_UDP_CKSUM, "UDP to the device");
	TEST_ASSERT_EQ(!!(tn.last_ol_flags & RTE_MBUF_F_TX_IP_CKSUM), !IP_IS_V6(peer), "IPv4 header too");
	TEST_ASSERT_EQ(tn.last_l3_len, hlen, "l3_len");
	TEST_ASSERT_EQ(tn.last_l4_len, UDP_HLEN, "l4_len");
	uh = rte_pktmbuf_mtod_offset(m, struct rte_udp_hdr *, hlen);
	TEST_ASSERT_EQ(uh->dgram_cksum, IP_IS_V6(peer) ?
		       rte_ipv6_phdr_cksum(rte_pktmbuf_mtod(m, void *), RTE_MBUF_F_TX_IPV6) :
		       rte_ipv4_phdr_cksum(rte_pktmbuf_mtod(m, void *), RTE_MBUF_F_TX_IPV4),
		       "pseudo-header sum for the device to finish");
	rte_pktmbuf_free(m);

	/* a chain whose segment boundary falls at an odd offset (DPDK's own
	   chain checksum gets that wrong) */
	for (i = 0; i < sizeof(big); i++)
		big[i] = (u8_t)(i * 7 + 3);
	p = pbuf_alloc(101);
	memcpy(rte_pktmbuf_mtod(p, void *), big, 101);
	rte_pktmbuf_chain(p, test_mbuf_chain(big + 101, sizeof(big) - 101));
	TEST_ASSERT_EQ(udp_sendto(pcb, p, peer, PEER_PORT), ERR_OK, "sendto, fragmented");
	rte_pktmbuf_free(p);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "first fragment sent");
	TEST_ASSERT_EQ(tn.last_ol_flags & RTE_MBUF_F_TX_L4_MASK, 0, "no device sums across fragments");
	/* the first fragment carries the UDP header (after the fragment
	   header over IPv6) with the whole datagram's checksum */
	uh = rte_pktmbuf_mtod_offset(m, struct rte_udp_hdr *, hlen + (IP_IS_V6(peer) ? 8 : 0));
	TEST_ASSERT_EQ(uh->dgram_cksum, udp_cksum(local, peer, uh, big, sizeof(big)),
		       "summed in software over the whole datagram");
	rte_pktmbuf_free(m);
	test_netif_drop_tx(&tn);

	tn.netif.chksum_flags = flags;
	tn.capture = 0;
	udp_remove(pcb);
}

static void test_udp_tx_offload_ipv4(void)
{
	tx_offload(&peer4, &tn.ip);
}

static void test_udp_tx_offload_ipv6(void)
{
	tx_offload(&peer6, &tn.ip6);
}

/* A NIC that parses tunnels reports the inner headers' checksums in
   RX_IP/L4_CKSUM_* (packet_type says it found a tunnel); the stack looks
   at the outer ones, whose only verdict is RX_OUTER_IP_CKSUM_BAD. */
static void rx_tunnel_verdicts(const ip_addr_t *peer, const ip_addr_t *local)
{
	struct udp_pcb *pcb = udp_new_ip_type(IPADDR_TYPE_ANY);
	u16_t hlen = IP_IS_V6(peer) ? IP6_HLEN : IP_HLEN;
	struct rte_mbuf *p;

	udp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT);
	udp_recv(pcb, recv_cb, NULL);
	memset(&rx, 0, sizeof(rx));

	p = test_udp_packet(peer, PEER_PORT, local, LOCAL_PORT, "tunnel", 6);
	p->packet_type = RTE_PTYPE_TUNNEL_VXLAN;
	p->ol_flags |= RTE_MBUF_F_RX_L4_CKSUM_BAD | RTE_MBUF_F_RX_IP_CKSUM_BAD;
	test_ip_input(&tn, p);
	TEST_ASSERT_EQ(rx.calls, 1, "bad inner checksums: the outer datagram is delivered");

	p = test_udp_packet(peer, PEER_PORT, local, LOCAL_PORT, "tunnel", 6);
	rte_pktmbuf_mtod_offset(p, u8_t *, hlen + UDP_HLEN)[0] ^= 0xff;
	p->packet_type = RTE_PTYPE_TUNNEL_VXLAN;
	p->ol_flags |= RTE_MBUF_F_RX_L4_CKSUM_GOOD | RTE_MBUF_F_RX_IP_CKSUM_GOOD;
	test_ip_input(&tn, p);
	TEST_ASSERT_EQ(rx.calls, 1, "good inner checksums: the outer UDP one is still verified");

	if (!IP_IS_V6(peer)) {
		p = test_udp_packet(peer, PEER_PORT, local, LOCAL_PORT, "tunnel", 6);
		rte_pktmbuf_mtod(p, struct rte_ipv4_hdr *)->hdr_checksum ^= 0xffff;
		p->packet_type = RTE_PTYPE_TUNNEL_GRE;
		p->ol_flags |= RTE_MBUF_F_RX_IP_CKSUM_GOOD;
		test_ip_input(&tn, p);
		TEST_ASSERT_EQ(rx.calls, 1, "and the outer IPv4 header's");

		p = test_udp_packet(peer, PEER_PORT, local, LOCAL_PORT, "tunnel", 6);
		rte_pktmbuf_mtod(p, struct rte_ipv4_hdr *)->hdr_checksum ^= 0xffff;
		p->packet_type = RTE_PTYPE_TUNNEL_GRE;
		p->ol_flags |= RTE_MBUF_F_RX_IP_CKSUM_GOOD | RTE_MBUF_F_RX_OUTER_IP_CKSUM_BAD;
		test_ip_input(&tn, p);
		TEST_ASSERT_EQ(rx.calls, 1, "an outer header the device found bad dropped");

		/* a port may not report packet types */
		p = test_udp_packet(peer, PEER_PORT, local, LOCAL_PORT, "tunnel", 6);
		p->ol_flags |= RTE_MBUF_F_RX_IP_CKSUM_GOOD | RTE_MBUF_F_RX_OUTER_IP_CKSUM_BAD;
		test_ip_input(&tn, p);
		TEST_ASSERT_EQ(rx.calls, 1, "whatever the packet type");
	}
	udp_remove(pcb);
}

static void test_udp_rx_tunnel_verdicts(void)
{
	rx_tunnel_verdicts(&peer4, &tn.ip);
	rx_tunnel_verdicts(&peer6, &tn.ip6);
}

static void test_udp_roundtrip_ipv4(void)
{
	roundtrip(&peer4, &tn.ip);
}

static void test_udp_roundtrip_ipv6(void)
{
	roundtrip(&peer6, &tn.ip6);
}

void test_udp(void)
{
	test_netif_add(&tn, "192.168.1.1", "255.255.255.0");
	test_netif_add_ip6(&tn, "fc00:1::1");
	test_ipaddr(&peer4, "192.168.1.2");
	test_ipaddr(&peer6, "fc00:1::2");

	RUN_TEST(test_udp_bind_connect);
	RUN_TEST(test_udp_bind_in_use);
	RUN_TEST(test_udp_ephemeral_ports);
	RUN_TEST(test_udp_alloc_failure);
	RUN_TEST(test_udp_roundtrip_ipv4);
	RUN_TEST(test_udp_roundtrip_ipv6);
	RUN_TEST(test_udp_link_local);
	RUN_TEST(test_udp_tx_offload_ipv4);
	RUN_TEST(test_udp_tx_offload_ipv6);
	RUN_TEST(test_udp_rx_tunnel_verdicts);

	test_netif_remove(&tn);
}
