/* SPDX-License-Identifier: BSD-3-Clause
 * 802.1Q: tagged frames reach the VLAN sub-interface, untagged and
 * priority-tagged ones the parent, and the sub-interface sends tagged
 * frames through the parent's driver.  Neighbors are cached per link.
 */
#include "test.h"
#include "harness.h"

#include "dpip/ethernet.h"
#include "dpip/etharp.h"
#include "dpip/udp.h"
#include "dpip/nd6.h"
#include "dpip/prot/nd6.h"
#include "dpip/prot/icmp6.h"

#include <rte_icmp.h>

#define VID  100
#define PORT 6666

static struct test_netif parent;
static struct netif child;
static ip_addr_t child_ip, parent_peer, child_peer, child_ip6;
static struct { int calls; u8_t netif_idx; } rx;

static void recv_cb(void *arg, struct udp_pcb *pcb, struct rte_mbuf *p,
		    const ip_addr_t *addr, u16_t port)
{
	(void)arg; (void)pcb; (void)addr; (void)port;
	if (p == NULL)
		return;	/* ICMP error, not for these tests */
	rx.calls++;
	rx.netif_idx = p->port;	/* set by ethernet_input */
	rte_pktmbuf_free(p);
}

/* UDP datagram from peer to dst in an Ethernet frame, tagged when vlan != 0. */
static void inject(const ip_addr_t *peer, const ip_addr_t *dst, u16_t vlan)
{
	struct rte_mbuf *p = test_udp_packet(peer, 1001, dst, PORT, "vlan", 4);

	memset(&rx, 0, sizeof(rx));
	ethernet_input(test_eth_frame(p, &parent.netif, RTE_ETHER_TYPE_IPV4, vlan), &parent.netif);
}

static void test_vlan_dispatch(void)
{
	struct udp_pcb *pcb = udp_new();

	udp_bind(pcb, IP_ANY_TYPE, PORT);
	udp_recv(pcb, recv_cb, NULL);

	inject(&child_peer, &child_ip, VID);
	TEST_ASSERT_EQ(rx.calls, 1, "tagged frame delivered");
	TEST_ASSERT_EQ(rx.netif_idx, netif_get_index(&child), "arrived on the VLAN netif");

	inject(&parent_peer, &parent.ip, 0);
	TEST_ASSERT_EQ(rx.calls, 1, "untagged frame delivered");
	TEST_ASSERT_EQ(rx.netif_idx, netif_get_index(&parent.netif), "arrived on the parent");

	inject(&parent_peer, &parent.ip, VID);
	TEST_ASSERT_EQ(rx.calls, 1, "tagged frame to the parent's address (weak host)");
	TEST_ASSERT_EQ(rx.netif_idx, netif_get_index(&child), "but it came in on the VLAN netif");

	inject(&child_peer, &child_ip, VID + 1);
	TEST_ASSERT_EQ(rx.calls, 0, "unknown VLAN dropped");

	inject(&child_peer, &child_ip, 0);
	TEST_ASSERT_EQ(rx.calls, 1, "untagged frame to the VLAN address accepted on the parent");
	TEST_ASSERT_EQ(rx.netif_idx, netif_get_index(&parent.netif), "on the parent");

	{
		struct rte_mbuf *p = test_udp_packet(&parent_peer, 1001, &parent.ip,
						     PORT, "prio", 4);

		memset(&rx, 0, sizeof(rx));
		p = test_eth_frame(p, &parent.netif, RTE_ETHER_TYPE_IPV4, 0);
		/* a priority tag: 802.1Q header with VID 0 */
		p->ol_flags |= RTE_MBUF_F_RX_VLAN_STRIPPED;
		p->vlan_tci = 5 << 13;
		ethernet_input(p, &parent.netif);
		TEST_ASSERT_EQ(rx.calls, 1, "priority-tagged frame delivered");
		TEST_ASSERT_EQ(rx.netif_idx, netif_get_index(&parent.netif), "to the parent");
	}
	udp_remove(pcb);

	{
		ip_addr_t bcast;
		u32_t tx = parent.tx_calls;

		test_ipaddr(&bcast, "192.168.70.255");	/* the VLAN netif's broadcast */
		inject(&bcast, &parent.ip, 0);
		TEST_ASSERT_EQ(parent.tx_calls, tx,
			       "another netif's directed broadcast as source: dropped, no port unreachable");
	}
}

static void test_vlan_output_tagged(void)
{
	struct udp_pcb *pcb = udp_new();
	struct rte_mbuf *p, *m;
	struct rte_ether_hdr *eth;
	u8_t *d;

	/* teach the VLAN netif the peer's MAC */
	ethernet_input(test_eth_frame(test_arp_reply(&child, "192.168.70.2"),
				      &parent.netif, RTE_ETHER_TYPE_ARP, VID), &parent.netif);

	udp_bind(pcb, IP_ANY_TYPE, PORT);
	p = pbuf_alloc(4);
	memcpy(rte_pktmbuf_mtod(p, void *), "tag!", 4);
	parent.capture = 1;
	TEST_ASSERT_EQ(udp_sendto(pcb, p, &child_peer, 9), ERR_OK, "sendto via VLAN netif");
	rte_pktmbuf_free(p);
	m = test_netif_pop_tx(&parent);
	TEST_ASSERT(m != NULL, "frame transmitted by the parent's driver");
	eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
	TEST_ASSERT_EQ(eth->ether_type, rte_cpu_to_be_16(RTE_ETHER_TYPE_VLAN), "802.1Q tagged");
	d = (u8_t *)(eth + 1);
	TEST_ASSERT_EQ((d[0] << 8 | d[1]) & 0xfff, VID, "VLAN id");
	TEST_ASSERT_EQ(d[2] << 8 | d[3], RTE_ETHER_TYPE_IPV4, "inner type IPv4");
	TEST_ASSERT(rte_is_same_ether_addr(&eth->dst_addr, &test_peer_mac), "to the resolved MAC");
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&parent) == NULL, "one frame only");
	parent.capture = 0;
	udp_remove(pcb);
}

/* Weak host on the way out as on the way in: a pcb bound to the VLAN
   netif's address answers a peer the route reaches through the parent,
   from the address it is bound to. */
static void udp_send_from(const ip_addr_t *local, const ip_addr_t *peer, const ip_addr_t *nobody)
{
	struct udp_pcb *pcb = udp_new_ip_type(IP_GET_TYPE(local));
	struct rte_mbuf *p = pbuf_alloc(4), *m;
	ip_addr_t src;

	memcpy(rte_pktmbuf_mtod(p, void *), "weak", 4);
	udp_bind(pcb, local, PORT);
	parent.capture = 1;
	TEST_ASSERT_EQ(udp_sendto(pcb, p, peer, 9), ERR_OK, "sendto");
	m = test_netif_pop_tx(&parent);
	TEST_ASSERT(m != NULL, "sent through the parent (its own output: no tag)");
	if (IP_IS_V6(local))
		ip_addr_copy_from_ip6_packed(src, IP6HDR_SRC(rte_pktmbuf_mtod(m, struct dpip_ip6_hdr *)));
	else
		ip_addr_set_ip4_u32_val(src, rte_pktmbuf_mtod(m, struct rte_ipv4_hdr *)->src_addr);
	TEST_ASSERT(ip_addr_eq(&src, local), "from the VLAN netif's address");
	rte_pktmbuf_free(m);

	udp_bind(pcb, nobody, PORT);
	TEST_ASSERT_EQ(udp_sendto(pcb, p, peer, 9), ERR_RTE, "an address no netif has is still refused");
	TEST_ASSERT(test_netif_pop_tx(&parent) == NULL, "and nothing sent from it");
	parent.capture = 0;
	rte_pktmbuf_free(p);
	udp_remove(pcb);
}

static void test_vlan_udp_send_weak_host(void)
{
	ip_addr_t peer6, nobody;

	test_ipaddr(&nobody, "192.168.99.1");
	udp_send_from(&child_ip, &parent_peer, &nobody);
	test_ipaddr(&peer6, "fc00:7::2");
	test_ipaddr(&nobody, "fc00:99::1");
	udp_send_from(&child_ip6, &peer6, &nobody);
}

/* Ask the parent for nbr's MAC with a datagram to it, sent at once if
   the MAC is known. */
static err_t resolve_on_parent(const ip_addr_t *nbr)
{
	struct rte_mbuf *m = test_udp_packet(&parent.ip6, 9, nbr, 9, "x", 1);
	err_t err = ethip6_output(&parent.netif, m, ip_2_ip6(nbr));

	rte_pktmbuf_free(m);
	return err;
}

/* From nbr to the VLAN address, tagged, with another MAC for nbr: a
   solicited NA for nbr, or an NS for the VLAN address. */
static void nd_on_child(u8_t type, const ip_addr_t *nbr)
{
	static const u8_t mac[6] = { 2, 9, 9, 9, 9, 9 };
	struct na_header *na;	/* an NS has the same layout, without flags */
	u16_t len = sizeof(*na) + 8;
	struct rte_mbuf *p = test_ip_packet(nbr, &child_ip6, IP6_NEXTH_ICMP6, len, (void **)&na);
	u8_t *opt = (u8_t *)(na + 1);

	test_ip_set_ttl(p, 255);
	memset(na, 0, sizeof(*na));
	na->type = type;
	if (type == ICMP6_TYPE_NA) {
		na->flags = ND6_FLAG_SOLICITED | ND6_FLAG_OVERRIDE;
		memcpy(&na->target_address, ip_2_ip6(nbr)->addr, 16);
		opt[0] = ND6_OPTION_TYPE_TARGET_LLADDR;
	} else {
		memcpy(&na->target_address, ip_2_ip6(&child_ip6)->addr, 16);
		opt[0] = ND6_OPTION_TYPE_SOURCE_LLADDR;
	}
	opt[1] = 1;
	memcpy(opt + 2, mac, 6);
	na->chksum = test_transport_cksum(p, IP6_NEXTH_ICMP6, len, nbr, &child_ip6);
	ethernet_input(test_eth_frame(p, &parent.netif, RTE_ETHER_TYPE_IPV6, VID), &parent.netif);
}

/* The same address on the VLAN is another neighbor: an NA or NS there
   leaves the parent's resolution of it alone. */
static void test_vlan_nd6_per_link(void)
{
	ip_addr_t nbr;
	struct rte_mbuf *m;
	s8_t idx;

	parent.capture = 1;
	test_ipaddr(&nbr, "fc00:7::5");
	TEST_ASSERT_EQ(resolve_on_parent(&nbr), ERR_OK, "queued");
	test_netif_drop_tx(&parent);	/* the solicitation */
	nd_on_child(ICMP6_TYPE_NA, &nbr);
	TEST_ASSERT(test_netif_pop_tx(&parent) == NULL, "advertisement on the VLAN: nothing sent");
	TEST_ASSERT_EQ(resolve_on_parent(&nbr), ERR_OK, "queued");
	TEST_ASSERT(test_netif_pop_tx(&parent) == NULL, "the parent is still resolving");

	/* on the VLAN too the neighbour is on-link, by an address of ours in
	   its prefix: what the parent knows of it is no route there */
	test_ipaddr(&nbr, "fc00:7::2");
	netif_add_ip6_address(&child, ip_2_ip6(&nbr), &idx);
	test_ipaddr(&nbr, "fc00:7::6");
	TEST_ASSERT_EQ(resolve_on_parent(&nbr), ERR_OK, "queued");
	test_netif_drop_tx(&parent);
	nd_on_child(ICMP6_TYPE_NS, &nbr);
	netif_ip6_addr_set_state(&child, idx, IP6_ADDR_INVALID);
	m = test_netif_pop_tx(&parent);
	TEST_ASSERT(m != NULL, "solicitation on the VLAN answered");
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&parent) == NULL, "and nothing else sent");
	TEST_ASSERT_EQ(resolve_on_parent(&nbr), ERR_OK, "queued");
	TEST_ASSERT(test_netif_pop_tx(&parent) == NULL, "the parent is still resolving");
	parent.capture = 0;
}

/* The MAC a datagram to dst leaves netif for, NULL while its next hop is
   being resolved (solicitations go to a group). */
static const u8_t *next_hop_on(struct netif *netif, const ip_addr_t *dst)
{
	static struct rte_ether_addr to;
	struct rte_mbuf *m = test_udp_packet(&parent.ip6, 9, dst, 9, "x", 1);
	const u8_t *hw = NULL;

	parent.capture = 1;
	ethip6_output(netif, m, ip_2_ip6(dst));
	rte_pktmbuf_free(m);
	while ((m = test_netif_pop_tx(&parent)) != NULL) {
		struct rte_ether_hdr *eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);

		if (rte_is_unicast_ether_addr(&eth->dst_addr)) {
			to = eth->dst_addr;
			hw = to.addr_bytes;
		}
		rte_pktmbuf_free(m);
	}
	parent.capture = 0;
	return hw;
}

/* A neighbour discovery message arriving untagged or on a VLAN. */
static void nd_input(const ip_addr_t *src, const ip_addr_t *dst, const void *msg,
		     u16_t len, u16_t vlan)
{
	ethernet_input(test_eth_frame(test_nd_packet(src, dst, msg, len), &parent.netif,
				      RTE_ETHER_TYPE_IPV6, vlan), &parent.netif);
}

/* A default router at the MAC ending in mac advertises itself there. */
static void router_advert(const ip_addr_t *router, u8_t mac, u16_t vlan)
{
	struct {
		struct ra_header h;
		u8_t sllao[8];
	} ra = { .h.type = ICMP6_TYPE_RA, .h.router_lifetime = RTE_BE16(1800),
		 .sllao = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, mac } };
	ip_addr_t allnodes;

	test_ipaddr(&allnodes, "ff02::1");
	nd_input(router, &allnodes, &ra, sizeof(ra), vlan);
}

/* The same link-local address on another link is another node: a Redirect
   from the VLAN, though its source reads like the destination's first hop
   on the parent, is not that router's (RFC 4861 8.1). */
static void test_vlan_nd6_redirect_other_link(void)
{
	struct {
		struct redirect_header h;
		u8_t tllao[8];
	} rd = { .h.type = ICMP6_TYPE_RD,
		 .tllao = { ND6_OPTION_TYPE_TARGET_LLADDR, 1, 2, 0, 0, 0, 0, 0xbd } };
	ip_addr_t router, target, far;
	const u8_t *hw;
	unsigned before;

	nd6_cleanup_netif(&parent.netif);
	nd6_cleanup_netif(&child);
	before = harness_mbufs_in_use();
	test_ipaddr(&router, "fe80::1");
	test_ipaddr(&target, "fe80::bad");
	test_ipaddr(&far, "2001:db8::1");
	router_advert(&router, 0xa, 0);
	hw = next_hop_on(&parent.netif, &far);
	TEST_ASSERT(hw != NULL && hw[5] == 0xa, "off-link: through the parent's router");

	memcpy(&rd.h.target_address, ip_2_ip6(&target)->addr, 16);
	memcpy(&rd.h.destination_address, ip_2_ip6(&far)->addr, 16);
	nd_input(&router, &child_ip6, &rd, sizeof(rd), VID);
	hw = next_hop_on(&parent.netif, &far);
	TEST_ASSERT(hw != NULL && hw[5] == 0xa, "still, after a Redirect on the VLAN");

	nd6_cleanup_netif(&parent.netif);
	nd6_cleanup_netif(&child);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* A destination's next hop is the route's on each link: after going out
   the VLAN through its router, the same destination routed out the parent
   goes through the parent's router, not into a search for the VLAN's
   router on the wrong link.  A Packet Too Big applies whichever netif it
   comes in on, bounded by the MTU of the link the route leaves by. */
static void test_vlan_nd6_destination_per_link(void)
{
	struct {
		struct rte_icmp_hdr h;	/* the MTU where an echo has its id and sequence */
		u8_t quoted[IP6_HLEN + 8];
	} ptb = { .h.icmp_type = ICMP6_TYPE_PTB };
	ip_addr_t r1, r2, far, far_router;
	struct rte_mbuf *m;
	const u8_t *hw;
	unsigned before;

	nd6_cleanup_netif(&parent.netif);
	nd6_cleanup_netif(&child);
	before = harness_mbufs_in_use();
	test_ipaddr(&r1, "fe80::1");
	test_ipaddr(&r2, "fe80::2");
	test_ipaddr(&far, "2001:db8::1");
	test_ipaddr(&far_router, "2001:db8::ffff");
	router_advert(&r1, 0xa, 0);
	router_advert(&r2, 0xb, VID);

	hw = next_hop_on(&child, &far);
	TEST_ASSERT(hw != NULL && hw[5] == 0xb, "out the VLAN: through its router");
	hw = next_hop_on(&parent.netif, &far);
	TEST_ASSERT(hw != NULL && hw[5] == 0xa, "out the parent: through the parent's");
	hw = next_hop_on(&child, &far);
	TEST_ASSERT(hw != NULL && hw[5] == 0xb, "and out the VLAN as before");

	child.mtu6 = 1400;	/* as its router might advertise */
	m = test_udp_packet(&parent.ip6, 9, &far, 9, "x", 1);
	memcpy(ptb.quoted, rte_pktmbuf_mtod(m, void *), sizeof(ptb.quoted));
	rte_pktmbuf_free(m);
	ptb.h.icmp_seq_nb = RTE_BE16(1450);
	nd_input(&far_router, &parent.ip6, &ptb, sizeof(ptb), VID);
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&far), &parent.netif), 1450,
		       "a Packet Too Big on the VLAN lowers the route out the parent");
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&far), &child), 1400,
		       "not the one out the VLAN, already below it");

	child.mtu6 = child.mtu;
	nd6_cleanup_netif(&parent.netif);
	nd6_cleanup_netif(&child);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

static void test_netif_find_name(void)
{
	unsigned n = parent.netif.num;
	char name[32];
	ip6_addr_t a;

	snprintf(name, sizeof(name), "ut%u", n);
	TEST_ASSERT(netif_find(name) == &parent.netif, "exact name");
	snprintf(name, sizeof(name), "fe80::1%%ut%u", n);
	TEST_ASSERT(ip6addr_aton(name, &a) && ip6_addr_has_zone(&a), "zoned by name");

	snprintf(name, sizeof(name), "ut%u", n + 256);
	TEST_ASSERT(netif_find(name) == NULL, "a number past 255 does not wrap");
	snprintf(name, sizeof(name), "ut%ux", n);
	TEST_ASSERT(netif_find(name) == NULL, "trailing characters");
	snprintf(name, sizeof(name), "ut %u", n);
	TEST_ASSERT(netif_find(name) == NULL, "leading space");
	snprintf(name, sizeof(name), "ut+%u", n);
	TEST_ASSERT(netif_find(name) == NULL, "sign");
	TEST_ASSERT(netif_find("ut") == NULL, "no number");
	snprintf(name, sizeof(name), "fe80::1%%ut%ux", n);
	TEST_ASSERT(ip6addr_aton(name, &a) && !ip6_addr_has_zone(&a),
		    "a malformed name gives no zone");
}

static void test_vlan_add_refused(void)
{
	static struct netif extra[254];
	int i;

	TEST_ASSERT(netif_add_vlan(&child, &parent.netif, VID + 1) == NULL,
		    "a netif already added is refused");
	TEST_ASSERT(ip4_addr_eq(netif_ip4_addr(&child), ip_2_ip4(&child_ip)) &&
		    child.vlan_id == VID, "and left as it was");

	/* the parent, the child and 253 more make 255, the most there are numbers for */
	for (i = 0; i < 253; i++)
		TEST_ASSERT(netif_add_vlan(&extra[i], &parent.netif, 1000 + i) == &extra[i],
			    "netif_add_vlan");
	TEST_ASSERT(netif_add_vlan(&extra[253], &parent.netif, 2000) == NULL,
		    "a 256th netif is refused");
	for (i = 0; i < 253; i++)
		netif_remove(&extra[i]);
}

void test_vlan(void)
{
	ip4_addr_t mask;

	test_netif_add(&parent, "192.168.7.1", "255.255.255.0");
	TEST_ASSERT(netif_add_vlan(&child, &parent.netif, 0) == NULL, "VID 0 refused");
	TEST_ASSERT(netif_add_vlan(&child, &parent.netif, VID) == &child, "netif_add_vlan");
	TEST_ASSERT(child.mtu == parent.netif.mtu && child.mtu6 == parent.netif.mtu,
		    "the parent's MTU");
	test_ipaddr(&child_ip, "192.168.70.1");
	ip4addr_aton("255.255.255.0", &mask);
	netif_set_addr(&child, ip_2_ip4(&child_ip), &mask, NULL);
	netif_set_link_up(&child);
	netif_set_up(&child);
	netif_set_default(&parent.netif);
	test_ipaddr(&parent_peer, "192.168.7.2");
	test_ipaddr(&child_peer, "192.168.70.2");
	test_netif_add_ip6(&parent, "fc00:7::1");
	test_ipaddr(&child_ip6, "fc00:70::1");
	netif_add_ip6_address(&child, ip_2_ip6(&child_ip6), NULL);

	RUN_TEST(test_vlan_dispatch);
	RUN_TEST(test_vlan_output_tagged);
	RUN_TEST(test_vlan_udp_send_weak_host);
	RUN_TEST(test_vlan_nd6_per_link);
	RUN_TEST(test_vlan_nd6_redirect_other_link);
	RUN_TEST(test_vlan_nd6_destination_per_link);
	RUN_TEST(test_netif_find_name);
	RUN_TEST(test_vlan_add_refused);

	test_netif_remove(&parent);
	TEST_ASSERT(netif_list == NULL, "removing the parent removed the VLAN netif");
}
