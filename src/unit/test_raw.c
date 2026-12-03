/* SPDX-License-Identifier: BSD-3-Clause
 * RAW IP: PCB API plus receive and reply of a custom protocol, IPv4 and IPv6.
 */
#include "test.h"
#include "harness.h"

#include "dpip/raw.h"
#include "dpip/prot/ip.h"

#define PROTO 253

static struct test_netif tn;
static ip_addr_t peer4, peer6;

static struct {
	int calls;
	u16_t len;
	int consume;
	ip_addr_t addr;
} rx;

static u8_t recv_cb(void *arg, struct raw_pcb *pcb, struct rte_mbuf *p,
		    const ip_addr_t *addr)
{
	(void)arg; (void)pcb;
	rx.calls++;
	ip_addr_copy(rx.addr, *addr);
	rx.len = rte_pktmbuf_pkt_len(p);	/* includes the IP header */
	if (!rx.consume)
		return 0;		/* let the stack drop it */
	rte_pktmbuf_free(p);
	return 1;
}

static struct rte_mbuf *raw_packet(const ip_addr_t *peer, const ip_addr_t *local,
				   u8_t proto, const void *data, u16_t len)
{
	void *payload;
	struct rte_mbuf *p = test_ip_packet(peer, local, proto, len, &payload);

	memcpy(payload, data, len);
	return p;
}

static void test_raw_pcb_api(void)
{
	struct raw_pcb *pcb = raw_new(PROTO);
	ip_addr_t any;

	TEST_ASSERT(pcb != NULL, "raw_new");
	TEST_ASSERT_EQ(pcb->protocol, PROTO, "protocol");
	ip_addr_set_any(0, &any);
	TEST_ASSERT_EQ(raw_bind(pcb, &any), ERR_OK, "bind");
	raw_bind_netif(pcb, &tn.netif);
	TEST_ASSERT_EQ(raw_connect(pcb, &peer4), ERR_OK, "connect");
	TEST_ASSERT(raw_is_flag_set(pcb, RAW_FLAGS_CONNECTED), "connected");
	raw_disconnect(pcb);
	TEST_ASSERT(!raw_is_flag_set(pcb, RAW_FLAGS_CONNECTED), "disconnected");
	TEST_ASSERT_EQ(pcb->netif_idx, netif_get_index(&tn.netif), "netif binding kept");
	raw_remove(pcb);
}

static void roundtrip(const ip_addr_t *peer, const ip_addr_t *local)
{
	struct raw_pcb *pcb = raw_new_ip_type(IPADDR_TYPE_ANY, PROTO);
	struct rte_mbuf *p, *m;
	unsigned before = harness_mbufs_in_use();
	u16_t hlen = IP_IS_V6(peer) ? IP6_HLEN : IP_HLEN;

	TEST_ASSERT_EQ(raw_bind(pcb, IP_ANY_TYPE), ERR_OK, "bind");
	raw_recv(pcb, recv_cb, NULL);
	memset(&rx, 0, sizeof(rx));

	rx.consume = 1;
	test_ip_input(&tn, raw_packet(peer, local, PROTO, "raw data", 8));
	TEST_ASSERT_EQ(rx.calls, 1, "delivered");
	TEST_ASSERT_EQ(rx.len, hlen + 8, "payload includes IP header");

	rx.consume = 0;
	test_ip_input(&tn, raw_packet(peer, local, PROTO, "raw data", 8));
	TEST_ASSERT_EQ(rx.calls, 2, "delivered again");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "unconsumed packet freed by stack");

	test_ip_input(&tn, raw_packet(peer, local, PROTO + 1, "x", 1));
	TEST_ASSERT_EQ(rx.calls, 2, "other protocol not delivered");

	p = pbuf_alloc(4);
	memcpy(rte_pktmbuf_mtod(p, void *), "pong", 4);
	tn.capture = 1;
	TEST_ASSERT_EQ(raw_sendto(pcb, p, peer), ERR_OK, "sendto");
	rte_pktmbuf_free(p);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "transmitted");
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(m), hlen + 4, "ip+payload");
	if (IP_IS_V6(peer))
		TEST_ASSERT_EQ(rte_pktmbuf_mtod(m, struct rte_ipv6_hdr *)->proto, PROTO, "proto");
	else
		TEST_ASSERT_EQ(rte_pktmbuf_mtod(m, struct rte_ipv4_hdr *)->next_proto_id, PROTO, "proto");
	TEST_ASSERT(memcmp(rte_pktmbuf_mtod_offset(m, void *, hlen), "pong", 4) == 0, "payload");
	rte_pktmbuf_free(m);

	if (IP_IS_V6(peer)) {
		/* RFC 3542 IPV6_CHECKSUM: the stack sums the payload into it,
		   whatever the field held before */
		raw_set_ipv6_checksum(pcb, 2);
		p = pbuf_alloc(8);
		memcpy(rte_pktmbuf_mtod(p, void *), "\x80\0\xff\xffping", 8);
		TEST_ASSERT_EQ(raw_sendto(pcb, p, peer), ERR_OK, "sendto, checksummed");
		rte_pktmbuf_free(p);
		m = test_netif_pop_tx(&tn);
		TEST_ASSERT(m != NULL, "transmitted");
		TEST_ASSERT_EQ(test_transport_cksum(m, PROTO, 8, local, peer), 0, "valid checksum");
		rte_pktmbuf_free(m);

		/* a chain without headroom goes behind a header mbuf, which
		   leaves the payload's own head with its segment's length */
		p = rte_pktmbuf_alloc(unit_pktmbuf_pool);
		p->data_off = 8;
		memcpy(rte_pktmbuf_append(p, 8), "\x80\0\xff\xffping", 8);
		rte_pktmbuf_chain(p, test_mbuf_chain("and a second segment", 20));
		TEST_ASSERT_EQ(raw_sendto(pcb, p, peer), ERR_OK, "sendto, chained");
		TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(p), 28, "the caller's chain as it was");
		rte_pktmbuf_free(p);
		m = test_netif_pop_tx(&tn);
		TEST_ASSERT(m != NULL, "transmitted");
		TEST_ASSERT_EQ(test_transport_cksum(m, PROTO, 28, local, peer), 0,
			       "valid checksum over the chain");
		rte_pktmbuf_free(m);
		raw_set_ipv6_checksum(pcb, -1);
	}
	tn.capture = 0;

	raw_remove(pcb);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

static void test_raw_roundtrip_ipv4(void)
{
	roundtrip(&peer4, &tn.ip);
}

static void test_raw_roundtrip_ipv6(void)
{
	roundtrip(&peer6, &tn.ip6);
}

static int removed;

/* a one-shot receiver: removes its own pcb, eats p when arg is set */
static u8_t remove_cb(void *arg, struct raw_pcb *pcb, struct rte_mbuf *p,
		      const ip_addr_t *addr)
{
	(void)addr;
	removed++;
	raw_remove(pcb);
	if (arg == NULL)
		return 0;
	rte_pktmbuf_free(p);
	return 1;
}

static void test_raw_recv_removes_pcb(void)
{
	unsigned before = harness_mbufs_in_use();
	int eat;

	for (eat = 0; eat <= 1; eat++) {
		struct raw_pcb *a = raw_new_ip_type(IPADDR_TYPE_ANY, PROTO);
		struct raw_pcb *b = raw_new_ip_type(IPADDR_TYPE_ANY, PROTO);	/* offered first */

		raw_bind(a, IP_ANY_TYPE);
		raw_bind(b, IP_ANY_TYPE);
		raw_recv(a, remove_cb, eat ? &eat : NULL);
		raw_recv(b, recv_cb, NULL);
		memset(&rx, 0, sizeof(rx));
		removed = 0;
		test_ip_input(&tn, raw_packet(&peer4, &tn.ip, PROTO, "x", 1));
		test_ip_input(&tn, raw_packet(&peer4, &tn.ip, PROTO, "x", 1));
		TEST_ASSERT_EQ(removed, 1, "a saw one packet");
		TEST_ASSERT_EQ(rx.calls, 2, "b saw both");
		raw_remove(b);
	}
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

static u8_t remove_other_cb(void *arg, struct raw_pcb *pcb, struct rte_mbuf *p,
			    const ip_addr_t *addr)
{
	struct raw_pcb **other = arg;

	(void)pcb; (void)p; (void)addr;
	if (*other != NULL)
		raw_remove(*other);
	*other = NULL;
	return 0;
}

/* A callback removes the pcb that would be offered the packet next: the
   walk goes on with the one after it. */
static void test_raw_recv_removes_next_pcb(void)
{
	unsigned before = harness_mbufs_in_use();
	size_t blocks = unit_alloc_outstanding;
	struct raw_pcb *a = raw_new_ip_type(IPADDR_TYPE_ANY, PROTO);
	struct raw_pcb *b = raw_new_ip_type(IPADDR_TYPE_ANY, PROTO);
	struct raw_pcb *c = raw_new_ip_type(IPADDR_TYPE_ANY, PROTO);	/* offered first */

	raw_bind(a, IP_ANY_TYPE);
	raw_bind(b, IP_ANY_TYPE);
	raw_bind(c, IP_ANY_TYPE);
	raw_recv(a, recv_cb, NULL);
	raw_recv(b, recv_cb, NULL);
	raw_recv(c, remove_other_cb, &b);
	memset(&rx, 0, sizeof(rx));
	test_ip_input(&tn, raw_packet(&peer4, &tn.ip, PROTO, "x", 1));
	TEST_ASSERT(b == NULL, "b removed");
	TEST_ASSERT_EQ(rx.calls, 1, "a saw the packet, once; b did not");
	raw_remove(a);
	raw_remove(c);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
	TEST_ASSERT_EQ(unit_alloc_outstanding, blocks, "no pcb leaked");
}

/* Link-local addresses carry the netif's zone on both sides of the match. */
static void test_raw_link_local(void)
{
	struct raw_pcb *pcb = raw_new_ip_type(IPADDR_TYPE_V6, PROTO);
	ip_addr_t ll, peer, zoned_peer;
	unsigned before = harness_mbufs_in_use();

	test_ipaddr(&ll, "fe80::1");
	test_ipaddr(&peer, "fe80::2");
	netif_add_ip6_address(&tn.netif, ip_2_ip6(&ll), NULL);
	raw_bind(pcb, netif_ip_addr6(&tn.netif, 0));
	raw_recv(pcb, recv_cb, NULL);
	memset(&rx, 0, sizeof(rx));
	test_ip_input(&tn, raw_packet(&peer, &ll, PROTO, "x", 1));
	TEST_ASSERT_EQ(rx.calls, 1, "bound to the zoned link-local");
	TEST_ASSERT_EQ(ip6_addr_zone(ip_2_ip6(&rx.addr)), netif_get_index(&tn.netif),
		       "source zoned");

	raw_connect(pcb, &peer);
	test_ip_input(&tn, raw_packet(&peer, &ll, PROTO, "x", 1));
	TEST_ASSERT_EQ(rx.calls, 2, "connected to the unzoned peer");

	ip_addr_copy(zoned_peer, peer);
	ip6_addr_set_zone(ip_2_ip6(&zoned_peer), netif_get_index(&tn.netif));
	raw_connect(pcb, &zoned_peer);
	test_ip_input(&tn, raw_packet(&peer, &ll, PROTO, "x", 1));
	TEST_ASSERT_EQ(rx.calls, 3, "connected to the zoned peer");

	raw_bind(pcb, &ll);
	test_ip_input(&tn, raw_packet(&peer, &ll, PROTO, "x", 1));
	TEST_ASSERT_EQ(rx.calls, 4, "bound to the unzoned link-local");

	raw_remove(pcb);
	netif_ip6_addr_set_state(&tn.netif, 0, IP6_ADDR_INVALID);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

void test_raw(void)
{
	test_netif_add(&tn, "192.168.2.1", "255.255.255.0");
	test_netif_add_ip6(&tn, "fc00:2::1");
	test_ipaddr(&peer4, "192.168.2.2");
	test_ipaddr(&peer6, "fc00:2::2");

	RUN_TEST(test_raw_pcb_api);
	RUN_TEST(test_raw_roundtrip_ipv4);
	RUN_TEST(test_raw_roundtrip_ipv6);
	RUN_TEST(test_raw_recv_removes_pcb);
	RUN_TEST(test_raw_recv_removes_next_pcb);
	RUN_TEST(test_raw_link_local);

	test_netif_remove(&tn);
}
