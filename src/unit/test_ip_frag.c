/* SPDX-License-Identifier: BSD-3-Clause
 * IP fragmentation and reassembly (librte_ip_frag behind ip_frag.h).
 */
#include "test.h"
#include "harness.h"

#include "dpip/udp.h"
#include "dpip/raw.h"
#include "dpip/icmp.h"
#include "dpip/prot/icmp.h"
#include "dpip/prot/icmp6.h"

#define PORT 5555

static struct test_netif tn;
static ip_addr_t peer4, peer6;

static struct {
	int calls;
	u32_t len;
	u8_t data[16384];
} rx;

static void recv_cb(void *arg, struct udp_pcb *pcb, struct rte_mbuf *p,
		    const ip_addr_t *addr, u16_t port)
{
	(void)arg; (void)pcb; (void)addr; (void)port;
	if (p == NULL)
		return;	/* ICMP error, not for these tests */
	rx.calls++;
	rx.len = rte_pktmbuf_pkt_len(p);
	pbuf_copy_partial(p, rx.data, RTE_MIN(rx.len, (u32_t)sizeof(rx.data)), 0);
	rte_pktmbuf_free(p);
}

/* A complete UDP datagram (header + paylen bytes of pattern, checksummed
   for the given addresses) as bytes, ready to be cut into fragments. */
static u16_t udp_bytes(u8_t *buf, u16_t paylen, const ip_addr_t *peer, const ip_addr_t *local)
{
	struct udp_hdr *uh = (struct udp_hdr *)buf;
	u16_t len = UDP_HLEN + paylen, i;
	struct rte_mbuf *p;

	uh->src = rte_cpu_to_be_16(4444);
	uh->dest = rte_cpu_to_be_16(PORT);
	uh->len = rte_cpu_to_be_16(len);
	uh->chksum = 0;
	for (i = 0; i < paylen; i++)
		buf[UDP_HLEN + i] = (u8_t)(i * 7);
	/* checksum it as the stack would: over an IP packet carrying it */
	p = test_ip_packet(peer, local, IP_PROTO_UDP, 0, NULL);
	rte_pktmbuf_chain(p, test_mbuf_chain(buf, len));
	uh->chksum = test_transport_cksum(p, IP_PROTO_UDP, len, peer, local);
	rte_pktmbuf_free(p);
	return len;
}

static struct rte_mbuf *frag4(u16_t id, u16_t offset, int more, const u8_t *data, u16_t len)
{
	void *payload;
	struct rte_mbuf *p = test_ip_packet(&peer4, &tn.ip, IP_PROTO_UDP, len, &payload);

	memcpy(payload, data, len);
	test_ip4_set_frag(p, id, offset, more, 0);
	return p;
}

/* IPv6 fragment: the fragment header directly follows the base header. */
static struct rte_mbuf *frag6(u32_t id, u16_t offset, int more, const u8_t *data, u16_t len)
{
	struct rte_ipv6_fragment_ext *fh;
	struct rte_mbuf *p = test_ip_packet(&peer6, &tn.ip6, IP6_NEXTH_FRAGMENT,
					    sizeof(*fh) + len, (void **)&fh);

	fh->next_header = IP6_NEXTH_UDP;
	fh->reserved = 0;
	fh->frag_data = rte_cpu_to_be_16((offset & ~7) | (more ? 1 : 0));
	fh->id = rte_cpu_to_be_32(id);
	memcpy(fh + 1, data, len);
	return p;
}

static struct udp_pcb *listen_udp(void)
{
	struct udp_pcb *pcb = udp_new_ip_type(IPADDR_TYPE_ANY);

	udp_bind(pcb, IP_ANY_TYPE, PORT);
	udp_recv(pcb, recv_cb, NULL);
	memset(&rx, 0, sizeof(rx));
	return pcb;
}

static void test_ip4_reassemble_out_of_order(void)
{
	struct udp_pcb *pcb = listen_udp();
	static u8_t dgram[UDP_HLEN + 3000];
	u16_t len = udp_bytes(dgram, 3000, &peer4, &tn.ip);
	unsigned before = harness_mbufs_in_use();

	/* three fragments of 1480/1480/48 bytes, last one first */
	test_ip_input(&tn, frag4(77, 2960, 0, dgram + 2960, len - 2960));
	TEST_ASSERT_EQ(rx.calls, 0, "incomplete: nothing delivered");
	test_ip_input(&tn, frag4(77, 1480, 1, dgram + 1480, 1480));
	TEST_ASSERT_EQ(rx.calls, 0, "still incomplete");
	test_ip_input(&tn, frag4(77, 0, 1, dgram, 1480));
	TEST_ASSERT_EQ(rx.calls, 1, "delivered after the first fragment");
	TEST_ASSERT_EQ(rx.len, 3000, "full payload");
	TEST_ASSERT(memcmp(rx.data, dgram + UDP_HLEN, 3000) == 0, "payload intact");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "fragments freed");

	/* a lone fragment of another datagram is held until flushed */
	test_ip_input(&tn, frag4(78, 0, 1, dgram, 1480));
	TEST_ASSERT_EQ(rx.calls, 1, "fragment held");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before + 1, "held fragment counted");
	ip_frag_tmr();
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before + 1, "not expired yet");
	ip_frag_flush();
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "flushed");
	udp_remove(pcb);
}

static void test_ip6_reassemble(void)
{
	struct udp_pcb *pcb = listen_udp();
	static u8_t dgram[UDP_HLEN + 2000];
	u16_t len = udp_bytes(dgram, 2000, &peer6, &tn.ip6);

	test_ip_input(&tn, frag6(99, 1232, 0, dgram + 1232, len - 1232));
	TEST_ASSERT_EQ(rx.calls, 0, "incomplete");
	test_ip_input(&tn, frag6(99, 0, 1, dgram, 1232));
	TEST_ASSERT_EQ(rx.calls, 1, "delivered");
	TEST_ASSERT_EQ(rx.len, 2000, "full payload");
	TEST_ASSERT(memcmp(rx.data, dgram + UDP_HLEN, 2000) == 0, "payload intact");
	udp_remove(pcb);
}

/* Send a datagram larger than the MTU and put the fragments back together. */
static void fragment_output(const ip_addr_t *peer, u16_t paylen, int want_frags)
{
	struct udp_pcb *pcb = udp_new_ip_type(IPADDR_TYPE_ANY);
	struct rte_mbuf *p, *m;
	static u8_t payload[8192], got[8192];
	unsigned before = harness_mbufs_in_use();
	u16_t hlen = IP_IS_V6(peer) ? IP6_HLEN : IP_HLEN, i;
	u32_t id = 0, total = 0;
	int frags = 0;

	for (i = 0; i < paylen; i++)
		payload[i] = (u8_t)(i * 3);
	tn.capture = 1;
	udp_bind(pcb, IP_ANY_TYPE, PORT);

	p = test_mbuf_chain(payload, paylen);
	TEST_ASSERT_EQ(udp_sendto(pcb, p, peer, 9), ERR_OK, "sendto");
	rte_pktmbuf_free(p);

	while ((m = test_netif_pop_tx(&tn)) != NULL) {
		u16_t len, off, fhlen = hlen;
		u32_t fid;
		u8_t buf[1500];

		TEST_ASSERT(rte_pktmbuf_pkt_len(m) <= 1500, "fragment within MTU");
		if (IP_IS_V6(peer)) {
			struct rte_ipv6_hdr *iph = rte_pktmbuf_mtod(m, struct rte_ipv6_hdr *);
			struct rte_ipv6_fragment_ext *fh = (struct rte_ipv6_fragment_ext *)(iph + 1);

			TEST_ASSERT_EQ(iph->proto, IP6_NEXTH_FRAGMENT, "fragment header first");
			TEST_ASSERT_EQ(fh->next_header, IP6_NEXTH_UDP, "then UDP");
			len = rte_be_to_cpu_16(iph->payload_len) - sizeof(*fh);
			off = rte_be_to_cpu_16(fh->frag_data) & ~7;
			fid = fh->id;
			fhlen += sizeof(*fh);
		} else {
			struct rte_ipv4_hdr *iph = rte_pktmbuf_mtod(m, struct rte_ipv4_hdr *);

			TEST_ASSERT_EQ(rte_ipv4_cksum(iph), 0, "fragment header checksum");
			len = rte_be_to_cpu_16(iph->total_length) - IP_HLEN;
			off = (rte_be_to_cpu_16(iph->fragment_offset) & RTE_IPV4_HDR_OFFSET_MASK) * 8;
			fid = iph->packet_id;
		}
		if (frags == 0) {
			id = fid;
			TEST_ASSERT(id != 0 || !IP_IS_V6(peer), "identification set");
		}
		TEST_ASSERT_EQ(fid, id, "same identification");
		pbuf_copy_partial(m, buf, len, fhlen);
		if (off == 0)
			memcpy(got, buf + UDP_HLEN, len - UDP_HLEN);
		else
			memcpy(got + off - UDP_HLEN, buf, len);
		total += len;
		frags++;
		rte_pktmbuf_free(m);
	}
	TEST_ASSERT_EQ(frags, want_frags, "fragment count");
	TEST_ASSERT_EQ(total, UDP_HLEN + paylen, "all bytes sent");
	TEST_ASSERT(memcmp(got, payload, paylen) == 0, "payload reassembles");
	udp_remove(pcb);
	tn.capture = 0;
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

static void test_ip4_fragment_output(void)
{
	fragment_output(&peer4, 3000, 3);
	fragment_output(&peer4, 8000, 6);
}

static void test_ip6_fragment_output(void)
{
	fragment_output(&peer6, 2000, 2);
	fragment_output(&peer6, 8000, 6);
}

/* The harness netif captures copies: what the driver would be handed is
   looked at on the way to it. */
static struct {
	netif_output_fn output;
	netif_output_ip6_fn output_ip6;
	u32_t empty_segs;
} drv;

static void count_empty_segs(const struct rte_mbuf *p)
{
	for (; p != NULL; p = p->next)
		drv.empty_segs += rte_pktmbuf_data_len(p) == 0;
}

static err_t counting_output(struct netif *netif, struct rte_mbuf *p, const ip4_addr_t *dest)
{
	count_empty_segs(p);
	return drv.output(netif, p, dest);
}

static err_t counting_output_ip6(struct netif *netif, struct rte_mbuf *p, const ip6_addr_t *dest)
{
	count_empty_segs(p);
	return drv.output_ip6(netif, p, dest);
}

/* A RAW payload without headroom goes behind a header mbuf, which then
   holds the IP header and nothing else: DPDK's fragmenter attaches a
   segment to what is left of it, none, and some PMDs refuse a frame with
   an empty segment. */
static void fragment_header_only_head(const ip_addr_t *peer)
{
	struct raw_pcb *pcb = raw_new_ip_type(IPADDR_TYPE_ANY, 253);
	static u8_t payload[3000], got[3000];
	u16_t hlen = IP_IS_V6(peer) ? IP6_HLEN + 8 : IP_HLEN, i;
	unsigned before = harness_mbufs_in_use();
	struct rte_mbuf *p, *m;
	u32_t total = 0;
	err_t err;

	for (i = 0; i < sizeof(payload); i++)
		payload[i] = (u8_t)(i * 11 + 5);
	p = rte_pktmbuf_alloc(unit_pktmbuf_pool);
	p->data_off = 0;
	memcpy(rte_pktmbuf_append(p, 1000), payload, 1000);
	rte_pktmbuf_chain(p, test_mbuf_chain(payload + 1000, sizeof(payload) - 1000));

	memset(&drv, 0, sizeof(drv));
	drv.output = tn.netif.output;
	drv.output_ip6 = tn.netif.output_ip6;
	tn.netif.output = counting_output;
	tn.netif.output_ip6 = counting_output_ip6;
	tn.capture = 1;
	err = raw_sendto(pcb, p, peer);
	tn.netif.output = drv.output;
	tn.netif.output_ip6 = drv.output_ip6;
	tn.capture = 0;
	rte_pktmbuf_free(p);
	raw_remove(pcb);

	TEST_ASSERT_EQ(err, ERR_OK, "sendto");
	while ((m = test_netif_pop_tx(&tn)) != NULL) {
		u16_t len = rte_pktmbuf_pkt_len(m) - hlen, off;

		if (IP_IS_V6(peer))
			off = rte_be_to_cpu_16(rte_pktmbuf_mtod_offset(m, struct rte_ipv6_fragment_ext *,
								       IP6_HLEN)->frag_data) & ~7;
		else
			off = (rte_be_to_cpu_16(rte_pktmbuf_mtod(m, struct rte_ipv4_hdr *)->fragment_offset) &
			       RTE_IPV4_HDR_OFFSET_MASK) * 8;
		if (off + len <= sizeof(got))
			pbuf_copy_partial(m, got + off, len, hlen);
		total += len;
		rte_pktmbuf_free(m);
	}
	TEST_ASSERT_EQ(total, sizeof(payload), "all bytes sent");
	TEST_ASSERT(memcmp(got, payload, sizeof(payload)) == 0, "payload reassembles");
	TEST_ASSERT_EQ(drv.empty_segs, 0, "no empty segment handed to the driver");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

static void test_fragment_output_header_only_head(void)
{
	fragment_header_only_head(&peer4);
	fragment_header_only_head(&peer6);
}

/* A datagram longer than the 16-bit length field (a reassembly of jumbo
   fragments could make one) is refused before DPDK's fragmenter, whose
   capacity check truncates to 16 bits and then overran its output array. */
static void test_fragment_output_oversized(void)
{
	static u8_t data[70000];
	struct rte_mbuf *p = test_mbuf_chain(data, sizeof(data));
	u16_t mtu = tn.netif.mtu;

	rte_pktmbuf_mtod(p, u8_t *)[0] = 0x45;	/* IPv4, 20-byte header */
	tn.netif.mtu = 9000;
	TEST_ASSERT_EQ(ip4_frag_output(&tn.netif, p, ip_2_ip4(&peer4)), ERR_VAL,
		       "refused");
	tn.netif.mtu = mtu;
	rte_pktmbuf_free(p);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "nothing sent");
}

/* A datagram whose first fragment arrived but which never completes:
   its sender gets time exceeded; without the first fragment, or when it
   was an ICMP error itself, nothing. */
static void test_reassembly_timeout(void)
{
	struct udp_pcb *pcb = listen_udp();
	static u8_t dgram[UDP_HLEN + 3000];
	u16_t len = udp_bytes(dgram, 3000, &peer4, &tn.ip);
	uint64_t later = rte_rdtsc() + rte_get_tsc_hz() * (IP_REASS_MAXAGE + 1);
	struct rte_mbuf *m;
	u8_t *icmp;
	unsigned before = harness_mbufs_in_use();

	tn.capture = 1;
	test_ip_input(&tn, frag4(91, 0, 1, dgram, 1480));		/* first fragment only */
	test_ip_input(&tn, frag4(92, 1480, 1, dgram + 1480, 1480));	/* a later one only */
	ip_frag_expire(rte_rdtsc());
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "nothing before the timeout");
	ip_frag_expire(later);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "time exceeded sent");
	TEST_ASSERT_EQ(rte_pktmbuf_mtod(m, struct rte_ipv4_hdr *)->next_proto_id, IP_PROTO_ICMP, "ICMP");
	TEST_ASSERT_EQ(rte_pktmbuf_mtod_offset(m, u8_t *, IP_HLEN)[0], ICMP_TE, "time exceeded");
	TEST_ASSERT_EQ(rte_pktmbuf_mtod_offset(m, u8_t *, IP_HLEN)[1], ICMP_TE_FRAG, "reassembly");
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "one message: the later-only datagram draws none");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "fragments freed");

	m = test_ip_packet(&peer4, &tn.ip, IP_PROTO_ICMP, 1480, (void **)&icmp);
	memset(icmp, 0, 1480);
	icmp[0] = ICMP_DUR;
	test_ip4_set_frag(m, 94, 0, 1, 0);
	test_ip_input(&tn, m);
	ip_frag_expire(later);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "an ICMP error draws none");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "its fragment freed");

	len = udp_bytes(dgram, 2000, &peer6, &tn.ip6);
	test_ip_input(&tn, frag6(93, 0, 1, dgram, 1232));
	ip_frag_expire(later);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "time exceeded sent (v6)");
	TEST_ASSERT_EQ(rte_pktmbuf_mtod(m, struct rte_ipv6_hdr *)->proto, IP6_NEXTH_ICMP6, "ICMPv6");
	TEST_ASSERT_EQ(rte_pktmbuf_mtod_offset(m, u8_t *, IP6_HLEN)[0], ICMP6_TYPE_TE, "time exceeded");
	TEST_ASSERT_EQ(rte_pktmbuf_mtod_offset(m, u8_t *, IP6_HLEN)[1], ICMP6_TE_FRAG, "reassembly");
	rte_pktmbuf_free(m);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "fragments freed (v6)");
	(void)len;
	tn.capture = 0;
	udp_remove(pcb);
}

/* Overlapping fragments (RFC 5722 for IPv6, and the same policy for
   IPv4): the datagram is discarded, nothing is delivered from it. */
static void test_overlapping_fragments(void)
{
	struct udp_pcb *pcb = listen_udp();
	static u8_t dgram[UDP_HLEN + 3000];
	u16_t len = udp_bytes(dgram, 3000, &peer4, &tn.ip);
	unsigned before = harness_mbufs_in_use();

	test_ip_input(&tn, frag4(95, 0, 1, dgram, 1480));
	test_ip_input(&tn, frag4(95, 1000, 1, dgram + 1000, 1480));	/* overlaps the first */
	test_ip_input(&tn, frag4(95, 2960, 0, dgram + 2960, len - 2960));
	test_ip_input(&tn, frag4(95, 1480, 1, dgram + 1480, 1480));
	TEST_ASSERT_EQ(rx.calls, 0, "overlapping datagram not delivered (v4)");

	len = udp_bytes(dgram, 2000, &peer6, &tn.ip6);
	test_ip_input(&tn, frag6(96, 0, 1, dgram, 1232));
	test_ip_input(&tn, frag6(96, 800, 1, dgram + 800, 1232));	/* overlaps */
	test_ip_input(&tn, frag6(96, 1232, 0, dgram + 1232, len - 1232));
	TEST_ASSERT_EQ(rx.calls, 0, "overlapping datagram not delivered (v6)");
	ip_frag_flush();
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "all fragments freed");
	udp_remove(pcb);
}

/* A flood of lone first fragments fills the table, each to wait out
   IP_REASS_MAXAGE: the oldest make room for a datagram that then arrives
   (without Time Exceeded, they did not time out), instead of every
   sender's fragments being refused until they expire. */
static void reassembly_table_full(int v6)
{
	struct udp_pcb *pcb = listen_udp();
	static u8_t dgram[UDP_HLEN + 2000];
	u16_t len = v6 ? udp_bytes(dgram, 2000, &peer6, &tn.ip6) : udp_bytes(dgram, 2000, &peer4, &tn.ip);
	u16_t cut = v6 ? 1232 : 1480;
	unsigned before = harness_mbufs_in_use(), held, left;
	u32_t tx = tn.tx_calls;
	int i, calls;

#define FIRST(id)  (v6 ? frag6(id, 0, 1, dgram, cut) : frag4(id, 0, 1, dgram, cut))
#define LAST(id)   (v6 ? frag6(id, cut, 0, dgram + cut, len - cut) : frag4(id, cut, 0, dgram + cut, len - cut))
	for (i = 0; i < IP_REASS_MAX_ENTRIES; i++)
		test_ip_input(&tn, FIRST(1000 + i));
	held = harness_mbufs_in_use() - before;

	/* a fragment without payload is refused for itself, whatever the table holds */
	test_ip_input(&tn, v6 ? frag6(3000, 0, 1, dgram, 0) : frag4(3000, 0, 1, dgram, 0));
	if (harness_mbufs_in_use() - before != held)
		held = 0;

	test_ip_input(&tn, FIRST(2000));
	test_ip_input(&tn, LAST(2000));
	calls = rx.calls;
	if (calls == 1 && (rx.len != 2000 || memcmp(rx.data, dgram + UDP_HLEN, 2000) != 0))
		calls = -1;
	left = harness_mbufs_in_use() - before;

	/* the oldest went, the newest are still there */
	test_ip_input(&tn, LAST(1000));
	test_ip_input(&tn, LAST(1000 + IP_REASS_MAX_ENTRIES - 1));
#undef FIRST
#undef LAST
	ip_frag_flush();
	udp_remove(pcb);
	TEST_ASSERT_EQ(held, IP_REASS_MAX_ENTRIES, "the table is full, and stays so for a fragment it would refuse anyway");
	TEST_ASSERT_EQ(calls, 1, "a datagram arriving at a full table is reassembled");
	TEST_ASSERT(left < IP_REASS_MAX_ENTRIES && left >= IP_REASS_MAX_ENTRIES - RTE_LIBRTE_IP_FRAG_MAX_FRAG,
		    "a few datagrams made room, not the table");
	TEST_ASSERT_EQ(rx.calls, 2, "the oldest ones: the newest completes, the first does not");
	TEST_ASSERT_EQ(tn.tx_calls, tx, "no time exceeded for them");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "all fragments freed");
}

static void test_reassembly_table_full(void)
{
	reassembly_table_full(0);
	reassembly_table_full(1);
}

/* No fragment is held while the pool is below an eighth free. */
static void test_reassembly_pool_short(void)
{
	static struct rte_mbuf *taken[8192];
	static u8_t data[1480];
	uint64_t memerr = dpip_stats.ip.memerr, memerr6 = dpip_stats.ip6.memerr;
	unsigned before = harness_mbufs_in_use(), n = 0, held;

	while (rte_mempool_avail_count(unit_pktmbuf_pool) >= unit_pktmbuf_pool->size / 8)
		taken[n++] = rte_pktmbuf_alloc(unit_pktmbuf_pool);
	pbuf_pool_short_reset();	/* the stack samples the pool's state */
	test_ip_input(&tn, frag4(79, 0, 1, data, sizeof(data)));
	test_ip_input(&tn, frag6(97, 0, 1, data, 1232));
	held = harness_mbufs_in_use() - before - n;
	rte_pktmbuf_free_bulk(taken, n);
	pbuf_pool_short_reset();
	TEST_ASSERT_EQ(held, 0, "neither fragment held");
	TEST_ASSERT_EQ(dpip_stats.ip.memerr, memerr + 1, "IPv4 fragment refused");
	TEST_ASSERT_EQ(dpip_stats.ip6.memerr, memerr6 + 1, "IPv6 fragment refused");
}

void test_ip_frag(void)
{
	test_netif_add(&tn, "192.168.4.1", "255.255.255.0");
	test_netif_add_ip6(&tn, "fc00:4::1");
	test_ipaddr(&peer4, "192.168.4.2");
	test_ipaddr(&peer6, "fc00:4::2");

	RUN_TEST(test_ip4_reassemble_out_of_order);
	RUN_TEST(test_ip6_reassemble);
	RUN_TEST(test_ip4_fragment_output);
	RUN_TEST(test_ip6_fragment_output);
	RUN_TEST(test_fragment_output_header_only_head);
	RUN_TEST(test_fragment_output_oversized);
	RUN_TEST(test_reassembly_timeout);
	RUN_TEST(test_overlapping_fragments);
	RUN_TEST(test_reassembly_table_full);
	RUN_TEST(test_reassembly_pool_short);

	test_netif_remove(&tn);
}
