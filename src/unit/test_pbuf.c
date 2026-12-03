/* SPDX-License-Identifier: BSD-3-Clause
 * mbuf helpers and checksums.
 */
#include "test.h"
#include "harness.h"

#include "dpip/ip4_addr.h"

static void test_pbuf_alloc_headroom(void)
{
	struct rte_mbuf *p = pbuf_alloc(64);

	TEST_ASSERT(p != NULL, "pbuf_alloc failed");
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(p), 64, "pkt_len");
	TEST_ASSERT_EQ(rte_pktmbuf_data_len(p), 64, "data_len");
	TEST_ASSERT(rte_pktmbuf_prepend(p, SIZEOF_ETH_HDR + SIZEOF_VLAN_HDR + IP6_HLEN + TCP_HLEN) != NULL,
		    "room for Ethernet, VLAN, IPv6 and TCP headers");
	rte_pktmbuf_free(p);
}

static void test_pbuf_alloc_zero_and_oversize(void)
{
	struct rte_mbuf *p = pbuf_alloc(0);

	TEST_ASSERT(p != NULL, "zero-length alloc");
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(p), 0, "zero pkt_len");
	rte_pktmbuf_free(p);
	TEST_ASSERT(pbuf_alloc(65535) == NULL, "oversize must fail");
	/* the headers take none of the data room */
	p = pbuf_alloc(rte_pktmbuf_data_room_size(dpip_pktmbuf_pool) - RTE_PKTMBUF_HEADROOM);
	TEST_ASSERT(p != NULL, "alloc fills the data room");
	rte_pktmbuf_free(p);
}

static void test_pbuf_clone(void)
{
	struct rte_mbuf *p, *c;

	p = pbuf_alloc(32);
	TEST_ASSERT(p != NULL, "alloc");
	memset(rte_pktmbuf_mtod(p, void *), 0xAB, 32);
	c = pbuf_clone(p);
	TEST_ASSERT(c != NULL, "clone");
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(c), 32, "clone len");
	TEST_ASSERT(memcmp(rte_pktmbuf_mtod(c, void *),
			   rte_pktmbuf_mtod(p, void *), 32) == 0, "clone data");
	rte_pktmbuf_free(p);
	rte_pktmbuf_free(c);
}

/* Two-segment chain: realloc must trim across the segment boundary and
   drop the emptied tail. */
static void test_pbuf_realloc_chain(void)
{
	struct rte_mbuf *a = pbuf_alloc(100);
	struct rte_mbuf *b = pbuf_alloc(100);
	unsigned before = harness_mbufs_in_use();

	TEST_ASSERT(a && b, "alloc");
	rte_pktmbuf_chain(a, b);
	TEST_ASSERT_EQ(a->nb_segs, 2, "nb_segs");
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(a), 200, "pkt_len");

	pbuf_realloc(a, 150);
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(a), 150, "trimmed within tail");
	TEST_ASSERT_EQ(a->nb_segs, 2, "tail kept");

	pbuf_realloc(a, 100);
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(a), 100, "trimmed to head");
	TEST_ASSERT_EQ(a->nb_segs, 1, "tail freed");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before - 1, "tail returned to pool");

	pbuf_realloc(a, 40);
	TEST_ASSERT_EQ(rte_pktmbuf_data_len(a), 40, "trimmed head");
	rte_pktmbuf_free(a);
}

/* More than 64 KB to trim, as a frame with that much behind a short
   datagram: the count is not taken modulo 65536. */
static void test_pbuf_realloc_past_64k(void)
{
	unsigned before = harness_mbufs_in_use();
	struct rte_mbuf *a = pbuf_alloc(1000);
	int i;

	TEST_ASSERT(a != NULL, "alloc");
	for (i = 0; i < 70; i++) {
		struct rte_mbuf *b = pbuf_alloc(1000);

		TEST_ASSERT(b != NULL && rte_pktmbuf_chain(a, b) == 0, "chain");
	}
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(a), 71000, "pkt_len");
	pbuf_realloc(a, 1500);
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(a), 1500, "trimmed by 69500");
	TEST_ASSERT_EQ(a->nb_segs, 2, "segments");
	TEST_ASSERT_EQ(rte_pktmbuf_data_len(a->next), 500, "the second one cut");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before + 2, "the rest returned to the pool");
	rte_pktmbuf_free(a);
}

static void test_pbuf_copy_partial_chain(void)
{
	struct rte_mbuf *a = pbuf_alloc(10);
	struct rte_mbuf *b = pbuf_alloc(10);
	u8_t buf[20];
	int i;

	TEST_ASSERT(a && b, "alloc");
	for (i = 0; i < 10; i++) {
		rte_pktmbuf_mtod(a, u8_t *)[i] = (u8_t)i;
		rte_pktmbuf_mtod(b, u8_t *)[i] = (u8_t)(10 + i);
	}
	rte_pktmbuf_chain(a, b);

	TEST_ASSERT_EQ(pbuf_copy_partial(a, buf, 20, 0), 20, "copy all");
	for (i = 0; i < 20; i++)
		TEST_ASSERT_EQ(buf[i], i, "copied byte");
	TEST_ASSERT_EQ(pbuf_copy_partial(a, buf, 5, 8), 5, "copy across boundary");
	for (i = 0; i < 5; i++)
		TEST_ASSERT_EQ(buf[i], 8 + i, "boundary byte");
	TEST_ASSERT_EQ(pbuf_copy_partial(a, buf, 50, 15), 5, "copy clipped at end");

	rte_pktmbuf_free(a);
}

/* A chain longer than 64 KB, copied whole and from beyond 64 KB. */
static void test_pbuf_copy_partial_large(void)
{
	static u8_t buf[35 * 2000];
	struct rte_mbuf *p = NULL, *seg;
	u32_t i;

	for (i = 0; i < 35; i++) {
		seg = pbuf_alloc(2000);
		TEST_ASSERT(seg != NULL, "alloc");
		memset(rte_pktmbuf_mtod(seg, void *), (int)i, 2000);
		if (p == NULL)
			p = seg;
		else
			rte_pktmbuf_chain(p, seg);
	}
	TEST_ASSERT_EQ(pbuf_copy_partial(p, buf, rte_pktmbuf_pkt_len(p), 0), sizeof(buf),
		       "copy all");
	TEST_ASSERT_EQ(buf[sizeof(buf) - 1], 34, "last byte");
	TEST_ASSERT_EQ(pbuf_copy_partial(p, buf, 10, rte_pktmbuf_pkt_len(p) - 10), 10,
		       "copy from beyond 64 KB");
	TEST_ASSERT_EQ(buf[0], 34, "from the last segment");
	rte_pktmbuf_free(p);
}

static void test_inet_chksum(void)
{
	u16_t data[] = { 0x0001, 0xf203 };
	u16_t zero = 0;
	u8_t pat[33];
	unsigned cut[] = { 5, 8, 33 };	/* three odd-length segments */
	unsigned i, off;
	struct rte_mbuf *p, *seg;
	ip4_addr_t src, dst;

	TEST_ASSERT_EQ(inet_chksum(data, 4), 0x0dfb, "known checksum");
	TEST_ASSERT_EQ(inet_chksum(&zero, 2), 0xffff, "checksum of zero");

	p = pbuf_alloc(16);
	TEST_ASSERT(p != NULL, "alloc");
	memset(rte_pktmbuf_mtod(p, void *), 0, 16);
	TEST_ASSERT_EQ(inet_chksum_pbuf(p), 0xffff, "pbuf checksum of zeros");

	IP4_ADDR(&src, 192, 168, 0, 1);
	IP4_ADDR(&dst, 192, 168, 0, 2);
	memset(rte_pktmbuf_mtod(p, void *), 0xAB, 16);
	TEST_ASSERT_EQ(inet_chksum_pseudo(p, IP_PROTO_TCP, 16, &src, &dst),
		       rte_cpu_to_be_16(0x2138), "pseudo checksum");
	rte_pktmbuf_free(p);

	for (i = 0; i < sizeof(pat); i++)
		pat[i] = (u8_t)(i * 7 + 3);
	p = NULL;
	for (i = 0, off = 0; i < RTE_DIM(cut); off = cut[i++]) {
		seg = pbuf_alloc(cut[i] - off);
		TEST_ASSERT(seg != NULL, "alloc");
		memcpy(rte_pktmbuf_mtod(seg, void *), pat + off, cut[i] - off);
		if (p == NULL)
			p = seg;
		else
			rte_pktmbuf_chain(p, seg);
	}
	TEST_ASSERT_EQ(inet_chksum_pbuf(p), inet_chksum(pat, sizeof(pat)),
		       "chain with odd segments sums as flat memory");
	rte_pktmbuf_free(p);
}

/* The harness sums on its own (test_transport_cksum), so that every
   checksum a suite builds or verifies checks the stack's from outside:
   the two agree, and the harness's notices a flipped bit. */
static void test_harness_chksum(void)
{
	const char *addrs[][2] = { { "192.168.0.1", "192.168.0.2" },
				   { "fc00::1", "fc00::2" } };
	unsigned v, i;

	for (v = 0; v < RTE_DIM(addrs); v++) {
		ip_addr_t src, dst;
		struct rte_mbuf *p;
		void *payload;
		u16_t hlen, stack, ours;

		test_ipaddr(&src, addrs[v][0]);
		test_ipaddr(&dst, addrs[v][1]);
		p = test_ip_packet(&src, &dst, IP_PROTO_UDP, 33, &payload);
		TEST_ASSERT(p != NULL, "alloc");
		for (i = 0; i < 33; i++)
			((u8_t *)payload)[i] = (u8_t)(i * 7 + 3);
		hlen = rte_pktmbuf_pkt_len(p) - 33;
		ours = test_transport_cksum(p, IP_PROTO_UDP, 33, &src, &dst);
		rte_pktmbuf_adj(p, hlen);
		stack = ip_chksum_pseudo(p, IP_PROTO_UDP, 33, &src, &dst);
		rte_pktmbuf_prepend(p, hlen);
		((u8_t *)payload)[7] ^= 0x10;
		i = test_transport_cksum(p, IP_PROTO_UDP, 33, &src, &dst);
		rte_pktmbuf_free(p);
		TEST_ASSERT_EQ(ours, stack, "the harness and the stack agree");
		TEST_ASSERT(i != ours, "a flipped bit changes the sum");
	}
}

void test_pbuf(void)
{
	RUN_TEST(test_pbuf_alloc_headroom);
	RUN_TEST(test_pbuf_alloc_zero_and_oversize);
	RUN_TEST(test_pbuf_clone);
	RUN_TEST(test_pbuf_realloc_chain);
	RUN_TEST(test_pbuf_realloc_past_64k);
	RUN_TEST(test_pbuf_copy_partial_chain);
	RUN_TEST(test_pbuf_copy_partial_large);
	RUN_TEST(test_inet_chksum);
	RUN_TEST(test_harness_chksum);
}
