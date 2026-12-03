/* SPDX-License-Identifier: BSD-3-Clause
 * ARP: table maintenance and the request/queue/resolve path.
 */
#include "test.h"
#include "harness.h"

#include "dpip/etharp.h"
#include "dpip/ethernet.h"
#include "dpip/udp.h"

#include <rte_arp.h>

static struct test_netif tn;

static void setup(void)
{
	test_netif_add(&tn, "192.168.0.1", "255.255.0.0");
	tn.netif.output = etharp_output;	/* resolve through ARP */
	tn.capture = 1;
}

static void teardown(void)
{
	test_netif_remove(&tn);
}

/* Inject an ARP reply from 'ip' at test_peer_mac as if received on the wire. */
static void inject_arp_reply(const char *ip)
{
	ethernet_input(test_eth_frame(test_arp_reply(&tn.netif, ip), &tn.netif,
				      RTE_ETHER_TYPE_ARP, 0), &tn.netif);
}

static int find(const char *ip)
{
	ip4_addr_t a;
	const ip4_addr_t *ipret;
	struct eth_addr *ethret;

	ip4addr_aton(ip, &a);
	return etharp_find_addr(&tn.netif, &a, &ethret, &ipret) >= 0;
}

/* Decode a captured Ethernet frame as ARP; returns opcode or -1. */
static int captured_arp(struct rte_mbuf *m, u32_t *tip)
{
	struct rte_ether_hdr *eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
	struct rte_arp_hdr *arp = (struct rte_arp_hdr *)(eth + 1);

	if (eth->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_ARP))
		return -1;
	if (tip)
		*tip = arp->arp_data.arp_tip;
	return rte_be_to_cpu_16(arp->arp_opcode);
}

static void test_etharp_table_fill_and_expire(void)
{
	char ip[32];
	int i;

	TEST_ASSERT(!find("192.168.0.20"), "empty table");
	inject_arp_reply("192.168.0.20");
	TEST_ASSERT(find("192.168.0.20"), "reply creates entry");

	for (i = 0; i < ARP_TABLE_SIZE; i++) {
		snprintf(ip, sizeof(ip), "192.168.0.%d", 40 + i);
		inject_arp_reply(ip);
		TEST_ASSERT(find(ip), "entry created while filling");
	}
	/* table is full: one of the ARP_TABLE_SIZE + 1 entries was recycled */
	{
		int present = find("192.168.0.20");
		for (i = 0; i < ARP_TABLE_SIZE; i++) {
			snprintf(ip, sizeof(ip), "192.168.0.%d", 40 + i);
			present += find(ip);
		}
		TEST_ASSERT_EQ(present, ARP_TABLE_SIZE, "table holds ARP_TABLE_SIZE entries");
	}

	for (i = 0; i < ARP_MAXAGE + 1; i++)
		etharp_tmr();
	TEST_ASSERT(!find("192.168.0.40"), "entries expire");
	test_netif_drop_tx(&tn);
}

/* In a full table, hosts being resolved each take a stable mapping, never
   the gateway's, and keep their queued packets. */
static void test_etharp_full_table_keeps_stable(void)
{
	struct udp_pcb *upcb = udp_new();
	unsigned before = harness_mbufs_in_use();
	ip_addr_t dst;
	struct rte_mbuf *p, *m;
	char ip[32];
	int i, present = 0, sent = 0;

	ip4addr_aton("192.168.0.40", ip_2_ip4(&tn.netif.gw));
	inject_arp_reply("192.168.0.40");
	etharp_tmr();		/* the gateway's is the oldest entry */
	for (i = 1; i < ARP_TABLE_SIZE; i++) {
		snprintf(ip, sizeof(ip), "192.168.0.%d", 40 + i);
		inject_arp_reply(ip);
	}
	IP_SET_TYPE_VAL(dst, IPADDR_TYPE_V4);
	for (i = 0; i < 2; i++) {
		snprintf(ip, sizeof(ip), "192.168.1.%d", 90 + i);
		ip4addr_aton(ip, ip_2_ip4(&dst));
		p = pbuf_alloc(8);
		TEST_ASSERT_EQ(udp_sendto(upcb, p, &dst, 9), ERR_OK, "udp_sendto queued");
		rte_pktmbuf_free(p);
	}
	TEST_ASSERT(find("192.168.0.40"), "gateway kept");
	for (i = 1; i < ARP_TABLE_SIZE; i++) {
		snprintf(ip, sizeof(ip), "192.168.0.%d", 40 + i);
		present += find(ip);
	}
	TEST_ASSERT_EQ(present, ARP_TABLE_SIZE - 3, "two stable entries recycled");

	inject_arp_reply("192.168.1.90");
	inject_arp_reply("192.168.1.91");
	while ((m = test_netif_pop_tx(&tn)) != NULL) {
		sent += captured_arp(m, NULL) == -1;
		rte_pktmbuf_free(m);
	}
	TEST_ASSERT_EQ(sent, 2, "both queued datagrams sent");

	ip_addr_copy(tn.netif.gw, tn.ip);
	for (i = 0; i < ARP_MAXAGE + 1; i++)
		etharp_tmr();
	udp_remove(upcb);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* Sending to an unresolved host queues the packet, emits an ARP request,
   and transmits the queued packet once the reply arrives. */
static void test_etharp_resolve_queued_packet(void)
{
	struct udp_pcb *upcb = udp_new();
	ip_addr_t dst;
	struct rte_mbuf *p, *m;
	unsigned before = harness_mbufs_in_use();
	u32_t tip;
	ip4_addr_t target;

	TEST_ASSERT(upcb != NULL, "udp_new");
	ip4addr_aton("192.168.0.77", &target);
	ip4addr_aton("192.168.0.77", ip_2_ip4(&dst));
	IP_SET_TYPE_VAL(dst, IPADDR_TYPE_V4);

	p = pbuf_alloc(8);
	memcpy(rte_pktmbuf_mtod(p, void *), "resolve!", 8);
	TEST_ASSERT_EQ(udp_sendto(upcb, p, &dst, 9), ERR_OK, "udp_sendto queued");
	rte_pktmbuf_free(p);

	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "ARP request sent");
	TEST_ASSERT_EQ(captured_arp(m, &tip), RTE_ARP_OP_REQUEST, "is request");
	TEST_ASSERT_EQ(tip, target.addr, "request targets the host");
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "data not sent yet");

	inject_arp_reply("192.168.0.77");
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "queued packet transmitted after reply");
	TEST_ASSERT_EQ(captured_arp(m, NULL), -1, "it is not ARP");
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(m), 14 + 20 + 8 + 8, "eth+ip+udp+payload");
	rte_pktmbuf_free(m);

	/* a resolved host sends straight away */
	p = pbuf_alloc(4);
	TEST_ASSERT_EQ(udp_sendto(upcb, p, &dst, 9), ERR_OK, "udp_sendto direct");
	rte_pktmbuf_free(p);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL && captured_arp(m, NULL) == -1, "sent without ARP");
	rte_pktmbuf_free(m);

	udp_remove(upcb);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* Every fragment of a datagram waits on the entry, not only the last few. */
static void test_etharp_queue_holds_fragments(void)
{
	static u8_t data[8000];
	struct udp_pcb *upcb = udp_new();
	unsigned before = harness_mbufs_in_use();
	ip_addr_t dst;
	struct rte_mbuf *p, *m;
	u32_t bytes = 0;
	int sent = 0;

	test_ipaddr(&dst, "192.168.0.79");
	p = test_mbuf_chain(data, sizeof(data));
	TEST_ASSERT_EQ(udp_sendto(upcb, p, &dst, 9), ERR_OK, "udp_sendto queued");
	rte_pktmbuf_free(p);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL && captured_arp(m, NULL) == RTE_ARP_OP_REQUEST, "ARP request");
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "fragments not sent yet");

	inject_arp_reply("192.168.0.79");
	while ((m = test_netif_pop_tx(&tn)) != NULL) {
		TEST_ASSERT_EQ(captured_arp(m, NULL), -1, "a fragment");
		bytes += rte_pktmbuf_pkt_len(m) - RTE_ETHER_HDR_LEN - IP_HLEN;
		sent++;
		rte_pktmbuf_free(m);
	}
	TEST_ASSERT_EQ(sent, 6, "all six fragments sent");
	TEST_ASSERT_EQ(bytes, UDP_HLEN + sizeof(data), "the whole datagram");
	udp_remove(upcb);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* Check a captured ARP frame: from our addresses to the peer's MAC. */
static void check_arp_from_us(struct rte_mbuf *m, int op,
			      const struct rte_ether_addr *tha, u32_t tip)
{
	struct rte_ether_hdr *eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);
	struct rte_arp_hdr *arp = (struct rte_arp_hdr *)(eth + 1);

	TEST_ASSERT_EQ(captured_arp(m, NULL), op, "opcode");
	TEST_ASSERT(rte_is_same_ether_addr(&eth->dst_addr, &test_peer_mac), "eth dst");
	TEST_ASSERT(!memcmp(&eth->src_addr, tn.netif.hwaddr, 6), "eth src");
	TEST_ASSERT(!memcmp(&arp->arp_data.arp_sha, tn.netif.hwaddr, 6), "sha");
	TEST_ASSERT_EQ(arp->arp_data.arp_sip, ip4_addr_get_u32(netif_ip4_addr(&tn.netif)), "sip");
	TEST_ASSERT(rte_is_same_ether_addr(&arp->arp_data.arp_tha, tha), "tha");
	TEST_ASSERT_EQ(arp->arp_data.arp_tip, tip, "tip");
}

/* A request for our address is answered to the requester; an entry in use
   near its expiry is re-requested by unicast. */
static void test_etharp_reply_and_unicast_refresh(void)
{
	struct rte_mbuf *p = test_arp_reply(&tn.netif, "192.168.0.88");
	struct udp_pcb *upcb = udp_new();
	ip_addr_t dst;
	struct rte_mbuf *m;
	int i;

	rte_pktmbuf_mtod(p, struct rte_arp_hdr *)->arp_opcode =
	    rte_cpu_to_be_16(RTE_ARP_OP_REQUEST);
	ethernet_input(test_eth_frame(p, &tn.netif, RTE_ETHER_TYPE_ARP, 0), &tn.netif);
	ip4addr_aton("192.168.0.88", ip_2_ip4(&dst));
	IP_SET_TYPE_VAL(dst, IPADDR_TYPE_V4);

	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "reply sent");
	check_arp_from_us(m, RTE_ARP_OP_REPLY, &test_peer_mac, ip_2_ip4(&dst)->addr);
	rte_pktmbuf_free(m);
	TEST_ASSERT(find("192.168.0.88"), "requester cached");

	for (i = 0; i < ARP_MAXAGE - 30; i++)
		etharp_tmr();
	p = pbuf_alloc(4);
	TEST_ASSERT_EQ(udp_sendto(upcb, p, &dst, 9), ERR_OK, "udp_sendto");
	rte_pktmbuf_free(p);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "re-request sent");
	check_arp_from_us(m, RTE_ARP_OP_REQUEST, &ethzero, ip_2_ip4(&dst)->addr);
	rte_pktmbuf_free(m);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL && captured_arp(m, NULL) == -1, "data sent");
	rte_pktmbuf_free(m);
	udp_remove(upcb);
}

/* An ARP header split across segments is dropped, not read past the first. */
static void test_etharp_split_header_dropped(void)
{
	unsigned before = harness_mbufs_in_use();
	struct rte_mbuf *p = test_arp_reply(&tn.netif, "192.168.0.89");
	struct rte_mbuf *tail;

	rte_pktmbuf_mtod(p, struct rte_arp_hdr *)->arp_opcode =
	    rte_cpu_to_be_16(RTE_ARP_OP_REQUEST);
	tail = test_mbuf_chain(rte_pktmbuf_mtod_offset(p, u8_t *, 20), 8);
	rte_pktmbuf_trim(p, 8);
	rte_pktmbuf_chain(p, tail);
	ethernet_input(test_eth_frame(p, &tn.netif, RTE_ETHER_TYPE_ARP, 0), &tn.netif);

	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "no reply");
	TEST_ASSERT(!find("192.168.0.89"), "requester not cached");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* An interface taken down neither answers for its address (a standby
   would keep claiming one it shares) nor learns neighbors again. */
static void test_etharp_netif_down(void)
{
	struct rte_mbuf *p = test_arp_reply(&tn.netif, "192.168.0.90");
	u32_t tx;
	int cached;

	rte_pktmbuf_mtod(p, struct rte_arp_hdr *)->arp_opcode =
	    rte_cpu_to_be_16(RTE_ARP_OP_REQUEST);
	netif_set_down(&tn.netif);
	tx = tn.tx_calls;
	ethernet_input(test_eth_frame(p, &tn.netif, RTE_ETHER_TYPE_ARP, 0), &tn.netif);
	inject_arp_reply("192.168.0.91");
	tx = tn.tx_calls - tx;
	cached = find("192.168.0.90") || find("192.168.0.91");
	netif_set_up(&tn.netif);
	test_netif_drop_tx(&tn);	/* the request's answer, the gratuitous ARP */

	TEST_ASSERT_EQ(tx, 0, "no reply from a down netif");
	TEST_ASSERT(!cached, "nothing learned on a down netif");
}

/* RFC 1812 3.3.2: nobody's hardware address is a broadcast or multicast
   one (every frame for the address claimed would go to all), nor zero. */
static void test_etharp_group_sender_hwaddr(void)
{
	static const struct rte_ether_addr bad[] = {
		{ { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff } },
		{ { 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01 } },
		{ { 0 } },
	};
	const ip4_addr_t *ipret;
	struct eth_addr *ethret;
	ip4_addr_t known;
	u32_t tx = tn.tx_calls;
	unsigned i, op;

	ip4addr_aton("192.168.0.92", &known);
	inject_arp_reply("192.168.0.92");
	for (i = 0; i < RTE_DIM(bad); i++) {
		for (op = RTE_ARP_OP_REQUEST; op <= RTE_ARP_OP_REPLY; op++) {
			struct rte_mbuf *p = test_arp_reply(&tn.netif, op == RTE_ARP_OP_REPLY ?
							    "192.168.0.92" : "192.168.0.93");
			struct rte_arp_hdr *arp = rte_pktmbuf_mtod(p, struct rte_arp_hdr *);

			arp->arp_opcode = rte_cpu_to_be_16(op);
			arp->arp_data.arp_sha = bad[i];
			ethernet_input(test_eth_frame(p, &tn.netif, RTE_ETHER_TYPE_ARP, 0), &tn.netif);
		}
		TEST_ASSERT(!find("192.168.0.93"), "no entry for such a sender");
		TEST_ASSERT(etharp_find_addr(&tn.netif, &known, &ethret, &ipret) >= 0 &&
			    rte_is_same_ether_addr(ethret, &test_peer_mac),
			    "an existing entry is not overwritten");
	}
	TEST_ASSERT_EQ(tn.tx_calls, tx, "and its requests are not answered");
}

void test_etharp(void)
{
	setup();
	RUN_TEST(test_etharp_table_fill_and_expire);
	RUN_TEST(test_etharp_full_table_keeps_stable);
	RUN_TEST(test_etharp_resolve_queued_packet);
	RUN_TEST(test_etharp_queue_holds_fragments);
	RUN_TEST(test_etharp_reply_and_unicast_refresh);
	RUN_TEST(test_etharp_split_header_dropped);
	RUN_TEST(test_etharp_netif_down);
	RUN_TEST(test_etharp_group_sender_hwaddr);
	teardown();
}
