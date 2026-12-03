/* SPDX-License-Identifier: BSD-3-Clause
 * IP forwarding: packets not addressed to us are routed out again with the
 * TTL / hop limit decremented (hairpin allowed), or dropped when disabled.
 */
#include "test.h"
#include "harness.h"

#include "dpip/prot/icmp.h"
#include "dpip/prot/icmp6.h"

#include <rte_tcp.h>
#include <rte_udp.h>

static struct test_netif tn;
static ip_addr_t src4, dst4, src6, dst6;

static struct rte_mbuf *transit(const ip_addr_t *src, const ip_addr_t *dst, u8_t ttl, u16_t len)
{
	void *payload;
	struct rte_mbuf *p = test_ip_packet(src, dst, IP_PROTO_UDP, len, &payload);

	memset(payload, 0xab, len);
	test_ip_set_ttl(p, ttl);
	return p;
}

static u8_t icmp_type(const struct rte_mbuf *m)
{
	u16_t hlen = (rte_pktmbuf_mtod(m, const u8_t *)[0] >> 4) == 6 ? IP6_HLEN : IP_HLEN;

	return rte_pktmbuf_mtod_offset(m, const u8_t *, hlen)[0];
}

static void test_forward_ipv4(void)
{
	struct rte_mbuf *m;
	struct rte_ipv4_hdr *iph;
	unsigned before = harness_mbufs_in_use();

	test_ip_input(&tn, transit(&src4, &dst4, 64, 100));
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "forwarded out the default netif");
	iph = rte_pktmbuf_mtod(m, struct rte_ipv4_hdr *);
	TEST_ASSERT_EQ(iph->dst_addr, ip4_addr_get_u32(ip_2_ip4(&dst4)), "destination kept");
	TEST_ASSERT_EQ(iph->src_addr, ip4_addr_get_u32(ip_2_ip4(&src4)), "source kept");
	TEST_ASSERT_EQ(iph->time_to_live, 63, "TTL decremented");
	TEST_ASSERT_EQ(rte_ipv4_cksum(iph), 0, "checksum refreshed");
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(m), IP_HLEN + 100, "payload untouched");
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "exactly one packet");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no leak");
}

static void test_forward_ipv6(void)
{
	struct rte_mbuf *m;
	struct rte_ipv6_hdr *iph;
	unsigned before = harness_mbufs_in_use();

	test_ip_input(&tn, transit(&src6, &dst6, 64, 100));
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "forwarded out the default netif");
	iph = rte_pktmbuf_mtod(m, struct rte_ipv6_hdr *);
	TEST_ASSERT(memcmp(&iph->dst_addr, ip_2_ip6(&dst6)->addr, 16) == 0, "destination kept");
	TEST_ASSERT_EQ(iph->hop_limits, 63, "hop limit decremented");
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(m), IP6_HLEN + 100, "payload untouched");
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "exactly one packet");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no leak");
}

static void test_forward_ttl_expired(void)
{
	struct rte_mbuf *m;

	test_ip_input(&tn, transit(&src4, &dst4, 1, 100));
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "ICMP sent");
	TEST_ASSERT_EQ(rte_pktmbuf_mtod(m, struct rte_ipv4_hdr *)->next_proto_id, IP_PROTO_ICMP, "ICMP");
	TEST_ASSERT_EQ(icmp_type(m), ICMP_TE, "time exceeded");
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "not forwarded");

	test_ip_input(&tn, transit(&src6, &dst6, 1, 100));
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "ICMPv6 sent");
	TEST_ASSERT_EQ(rte_pktmbuf_mtod(m, struct rte_ipv6_hdr *)->proto, IP6_NEXTH_ICMP6, "ICMPv6");
	TEST_ASSERT_EQ(icmp_type(m), ICMP6_TYPE_TE, "time exceeded");
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "not forwarded");
}

/* ICMP (echo) probes get time exceeded like any packet; ICMP error
   messages and later fragments never do (RFC 1122 3.2.2, RFC 4443 2.4). */
static struct rte_mbuf *transit_icmp(const ip_addr_t *src, const ip_addr_t *dst, u8_t type)
{
	u8_t *icmp;
	struct rte_mbuf *p = test_ip_packet(src, dst, IP_IS_V6(src) ? IP6_NEXTH_ICMP6 : IP_PROTO_ICMP,
					    16, (void **)&icmp);

	memset(icmp, 0, 16);
	icmp[0] = type;
	test_ip_set_ttl(p, 1);
	return p;
}

static void test_forward_errors_about_errors(void)
{
	struct rte_mbuf *m, *p;

	test_ip_input(&tn, transit_icmp(&src4, &dst4, ICMP_ECHO));
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL && icmp_type(m) == ICMP_TE, "expired echo request draws time exceeded");
	rte_pktmbuf_free(m);

	test_ip_input(&tn, transit_icmp(&src4, &dst4, ICMP_DUR));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "expired ICMP error draws nothing");

	p = transit(&src4, &dst4, 1, 100);
	test_ip4_set_frag(p, 5, 1480, 0, 0);	/* a later fragment */
	test_ip_input(&tn, p);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "expired later fragment draws nothing");

	test_ip_input(&tn, transit_icmp(&src6, &dst6, ICMP6_TYPE_EREQ));
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL && icmp_type(m) == ICMP6_TYPE_TE, "expired echo request draws time exceeded (v6)");
	rte_pktmbuf_free(m);

	test_ip_input(&tn, transit_icmp(&src6, &dst6, ICMP6_TYPE_DUR));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "expired ICMPv6 error draws nothing");
}

static void test_forward_too_big(void)
{
	struct rte_mbuf *m, *p;
	int n = 0;

	/* IPv4 with DF: fragmentation needed */
	p = transit(&src4, &dst4, 64, 1600);
	test_ip4_set_frag(p, 1, 0, 0, 1);
	test_ip_input(&tn, p);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "ICMP sent");
	TEST_ASSERT_EQ(icmp_type(m), ICMP_DUR, "destination unreachable");
	TEST_ASSERT_EQ(rte_pktmbuf_mtod_offset(m, u8_t *, IP_HLEN)[1], ICMP_DUR_FRAG, "fragmentation needed");
	TEST_ASSERT_EQ(rte_be_to_cpu_16(*rte_pktmbuf_mtod_offset(m, u16_t *, IP_HLEN + 6)), 1500,
		       "next-hop MTU (RFC 1191)");
	{
		/* the quoted header as it came in: TTL and checksum intact */
		struct rte_ipv4_hdr *q = rte_pktmbuf_mtod_offset(m, struct rte_ipv4_hdr *,
								 IP_HLEN + 8);

		TEST_ASSERT_EQ(q->time_to_live, 64, "quoted TTL not decremented");
		TEST_ASSERT_EQ(rte_ipv4_cksum(q), 0, "quoted header checksum valid");
	}
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "not forwarded");

	/* IPv4 without DF: fragmented on the way out */
	test_ip_input(&tn, transit(&src4, &dst4, 64, 1600));
	while ((m = test_netif_pop_tx(&tn)) != NULL) {
		TEST_ASSERT(rte_pktmbuf_pkt_len(m) <= 1500, "fragment fits the MTU");
		TEST_ASSERT_EQ(rte_pktmbuf_mtod(m, struct rte_ipv4_hdr *)->time_to_live, 63, "TTL");
		n++;
		rte_pktmbuf_free(m);
	}
	TEST_ASSERT_EQ(n, 2, "two fragments");

	/* IPv6: routers never fragment */
	test_ip_input(&tn, transit(&src6, &dst6, 64, 1600));
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "ICMPv6 sent");
	TEST_ASSERT_EQ(icmp_type(m), ICMP6_TYPE_PTB, "packet too big");
	TEST_ASSERT_EQ(rte_be_to_cpu_32(*rte_pktmbuf_mtod_offset(m, u32_t *, IP6_HLEN + 4)), 1500, "MTU");
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "not forwarded");
}

static rte_be16_t *l4_cksum(struct rte_mbuf *p, u8_t proto)
{
	int v6 = (rte_pktmbuf_mtod(p, const u8_t *)[0] >> 4) == 6;

	return rte_pktmbuf_mtod_offset(p, rte_be16_t *, (v6 ? IP6_HLEN : IP_HLEN) +
				       (proto == IP_PROTO_TCP ?
					offsetof(struct rte_tcp_hdr, cksum) :
					offsetof(struct rte_udp_hdr, dgram_cksum)));
}

/* As virtio hands over what a guest left to its device (NEEDS_CSUM): the
   field holds the pseudo-header sum and the verdict is "none". */
static struct rte_mbuf *partial_cksum(struct rte_mbuf *p, u8_t proto)
{
	void *iph = rte_pktmbuf_mtod(p, void *);

	*l4_cksum(p, proto) = (rte_pktmbuf_mtod(p, const u8_t *)[0] >> 4) == 6 ?
			      rte_ipv6_phdr_cksum(iph, 0) : rte_ipv4_phdr_cksum(iph, 0);
	p->ol_flags |= RTE_MBUF_F_RX_L4_CKSUM_NONE;
	return p;
}

static const char l4_data[] = "summed by nobody yet";

static void forward_partial_cksum(const ip_addr_t *src, const ip_addr_t *dst)
{
	u16_t flags = tn.netif.chksum_flags;
	struct rte_mbuf *m;

	test_ip_input(&tn, partial_cksum(test_udp_packet(src, 1234, dst, 5678, l4_data,
							 sizeof(l4_data)), IP_PROTO_UDP));
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "UDP forwarded");
	TEST_ASSERT_EQ(test_transport_cksum(m, IP_PROTO_UDP, UDP_HLEN + sizeof(l4_data), src, dst), 0,
		       "UDP checksum completed");
	rte_pktmbuf_free(m);

	test_ip_input(&tn, partial_cksum(test_tcp_segment(src, 1234, dst, 5678, 1, 2, TCP_ACK, 1000,
							  l4_data, sizeof(l4_data)), IP_PROTO_TCP));
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "TCP forwarded");
	TEST_ASSERT_EQ(test_transport_cksum(m, IP_PROTO_TCP, TCP_HLEN + sizeof(l4_data), src, dst), 0,
		       "TCP checksum completed");
	rte_pktmbuf_free(m);

	/* a device that sums on transmit finishes it instead */
	tn.netif.chksum_flags &= ~(NETIF_CHECKSUM_GEN_TCP | NETIF_CHECKSUM_GEN_UDP);
	test_ip_input(&tn, partial_cksum(test_tcp_segment(src, 1234, dst, 5678, 1, 2, TCP_ACK, 1000,
							  l4_data, sizeof(l4_data)), IP_PROTO_TCP));
	tn.netif.chksum_flags = flags;
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "TCP forwarded to a summing device");
	TEST_ASSERT_EQ(tn.last_ol_flags & RTE_MBUF_F_TX_L4_MASK, RTE_MBUF_F_TX_TCP_CKSUM, "left to the device");
	TEST_ASSERT_EQ(tn.last_l3_len, IP_IS_V6(src) ? IP6_HLEN : IP_HLEN, "l3_len");
	TEST_ASSERT_EQ(tn.last_l4_len, TCP_HLEN, "l4_len");
	TEST_ASSERT_EQ(*l4_cksum(m, IP_PROTO_TCP), IP_IS_V6(src) ?
		       rte_ipv6_phdr_cksum(rte_pktmbuf_mtod(m, void *), RTE_MBUF_F_TX_IPV6) :
		       rte_ipv4_phdr_cksum(rte_pktmbuf_mtod(m, void *), RTE_MBUF_F_TX_IPV4),
		       "pseudo-header sum for the device to finish");
	rte_pktmbuf_free(m);

	/* any other verdict: the checksum is the end hosts' business */
	m = test_udp_packet(src, 1234, dst, 5678, l4_data, sizeof(l4_data));
	*l4_cksum(m, IP_PROTO_UDP) = RTE_BE16(0x1234);
	test_ip_input(&tn, m);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "forwarded");
	TEST_ASSERT_EQ(*l4_cksum(m, IP_PROTO_UDP), RTE_BE16(0x1234), "a wrong checksum is not repaired");
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "nothing else sent");
}

/* A router passes checksums on untouched, except the one its own device
   reported as not in the packet (RTE_MBUF_F_RX_L4_CKSUM_NONE): the next
   hop would drop what local delivery takes on the device's word. */
static void test_forward_partial_cksum_ipv4(void)
{
	static u8_t big[2000];
	struct rte_mbuf *m, *p;
	rte_be16_t want;
	unsigned i;

	forward_partial_cksum(&src4, &dst4);

	/* the TAP PMD says "none" of a datagram without a UDP checksum */
	p = test_udp_packet(&src4, 1234, &dst4, 5678, l4_data, sizeof(l4_data));
	*l4_cksum(p, IP_PROTO_UDP) = 0;
	p->ol_flags |= RTE_MBUF_F_RX_L4_CKSUM_NONE;
	test_ip_input(&tn, p);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "forwarded");
	TEST_ASSERT_EQ(*l4_cksum(m, IP_PROTO_UDP), 0, "no UDP checksum stays none");
	rte_pktmbuf_free(m);

	/* a fragment's transport checksum is not its own to complete */
	p = partial_cksum(test_udp_packet(&src4, 1234, &dst4, 5678, l4_data, sizeof(l4_data)),
			  IP_PROTO_UDP);
	want = *l4_cksum(p, IP_PROTO_UDP);
	test_ip4_set_frag(p, 7, 0, 1, 0);
	test_ip_input(&tn, p);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "fragment forwarded");
	TEST_ASSERT_EQ(*l4_cksum(m, IP_PROTO_UDP), want, "a fragment is left alone");
	rte_pktmbuf_free(m);

	/* fragmented on the way out: completed first, over the whole datagram */
	for (i = 0; i < sizeof(big); i++)
		big[i] = (u8_t)(i * 5 + 1);
	p = test_udp_packet(&src4, 1234, &dst4, 5678, big, sizeof(big));
	want = *l4_cksum(p, IP_PROTO_UDP);
	test_ip_input(&tn, partial_cksum(p, IP_PROTO_UDP));
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "first fragment");
	TEST_ASSERT_EQ(*l4_cksum(m, IP_PROTO_UDP), want, "the datagram's checksum, in software");
	rte_pktmbuf_free(m);
	test_netif_drop_tx(&tn);
}

static void test_forward_partial_cksum_ipv6(void)
{
	forward_partial_cksum(&src6, &dst6);
}

/* Link-local sources never leave their link (RFC 3927 7, RFC 4291 2.5.6). */
static void test_forward_link_local_source(void)
{
	ip_addr_t ll4, ll6;
	unsigned before = harness_mbufs_in_use();

	test_ipaddr(&ll4, "169.254.1.1");
	test_ipaddr(&ll6, "fe80::1");
	test_ip_input(&tn, transit(&ll4, &dst4, 64, 100));
	test_ip_input(&tn, transit(&ll6, &dst6, 64, 100));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "not forwarded");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "freed");
}

/* :: is never a destination (RFC 4291 2.5.2). */
static void test_forward_unspecified_destination(void)
{
	ip_addr_t any6;
	unsigned before = harness_mbufs_in_use();

	test_ipaddr(&any6, "::");
	test_ip_input(&tn, transit(&src6, &any6, 64, 100));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "not forwarded");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "freed");
}

/* What came in a link-layer broadcast is not forwarded (RFC 1812 5.3.4),
   and a frame for another host's MAC is not ours at all. */
static void test_forward_link_layer_destination(void)
{
	struct rte_mbuf *p;
	struct rte_ether_hdr *eth;

	p = test_eth_frame(transit(&src4, &dst4, 64, 100), &tn.netif, RTE_ETHER_TYPE_IPV4, 0);
	eth = rte_pktmbuf_mtod(p, struct rte_ether_hdr *);
	memset(&eth->dst_addr, 0xff, RTE_ETHER_ADDR_LEN);
	ethernet_input(p, &tn.netif);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "link broadcast not forwarded");

	p = test_eth_frame(transit(&src6, &dst6, 64, 100), &tn.netif, RTE_ETHER_TYPE_IPV6, 0);
	eth = rte_pktmbuf_mtod(p, struct rte_ether_hdr *);
	eth->dst_addr.addr_bytes[5] ^= 1;
	ethernet_input(p, &tn.netif);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "another host's frame not forwarded");
}

/* No route: destination unreachable (net) to an on-link sender,
   RFC 1812 5.2.7.1. */
static void test_forward_no_route(void)
{
	struct rte_mbuf *m;
	ip_addr_t onlink;

	test_ipaddr(&onlink, "192.168.6.9");
	netif_set_default(NULL);
	test_ip_input(&tn, transit(&onlink, &dst4, 64, 100));
	netif_set_default(&tn.netif);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "ICMP sent");
	TEST_ASSERT_EQ(icmp_type(m), ICMP_DUR, "destination unreachable");
	TEST_ASSERT_EQ(rte_pktmbuf_mtod_offset(m, const u8_t *, IP_HLEN)[1], ICMP_DUR_NET, "net");
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "not forwarded");
}

static void test_forwarding_disabled(void)
{
	unsigned before = harness_mbufs_in_use();

	ip_set_forwarding(0);
	test_ip_input(&tn, transit(&src4, &dst4, 64, 100));
	test_ip_input(&tn, transit(&src6, &dst6, 64, 100));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "dropped");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "dropped packets freed");
	ip_set_forwarding(1);
}

void test_forward(void)
{
	test_netif_add(&tn, "192.168.6.1", "255.255.255.0");
	test_netif_add_ip6(&tn, "fc00:6::1");
	test_ipaddr(&src4, "10.9.0.5");
	test_ipaddr(&dst4, "10.8.0.7");
	test_ipaddr(&src6, "fc00:9::5");
	test_ipaddr(&dst6, "fc00:8::7");
	tn.capture = 1;
	ip_set_forwarding(1);

	RUN_TEST(test_forward_ipv4);
	RUN_TEST(test_forward_ipv6);
	RUN_TEST(test_forward_ttl_expired);
	RUN_TEST(test_forward_errors_about_errors);
	RUN_TEST(test_forward_too_big);
	RUN_TEST(test_forward_partial_cksum_ipv4);
	RUN_TEST(test_forward_partial_cksum_ipv6);
	RUN_TEST(test_forward_link_local_source);
	RUN_TEST(test_forward_unspecified_destination);
	RUN_TEST(test_forward_link_layer_destination);
	RUN_TEST(test_forward_no_route);
	RUN_TEST(test_forwarding_disabled);

	ip_set_forwarding(0);
	test_netif_remove(&tn);
}
