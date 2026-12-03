/* SPDX-License-Identifier: BSD-3-Clause
 * ICMP / ICMPv6: echo, destination unreachable for closed UDP ports, and
 * neighbour discovery answers.
 */
#include "test.h"
#include "harness.h"

#include "dpip/prot/icmp.h"
#include "dpip/prot/icmp6.h"
#include "dpip/prot/nd6.h"
#include "dpip/udp.h"
#include "dpip/icmp.h"
#include "dpip/icmp6.h"
#include "dpip/nd6.h"
#include "dpip/priv/nd6_priv.h"
#include "dpip/ethernet.h"

#include <rte_icmp.h>

static struct test_netif tn;
static ip_addr_t peer4, peer6;

/* Echo request with 'len' bytes of pattern; checksum valid. */
static struct rte_mbuf *echo_request(const ip_addr_t *peer, const ip_addr_t *local, u16_t len)
{
	struct rte_icmp_hdr *ih;
	u8_t proto = IP_IS_V6(peer) ? IP6_NEXTH_ICMP6 : IP_PROTO_ICMP;
	struct rte_mbuf *p = test_ip_packet(peer, local, proto, sizeof(*ih) + len, (void **)&ih);
	u16_t i;

	ih->icmp_type = IP_IS_V6(peer) ? ICMP6_TYPE_EREQ : ICMP_ECHO;
	ih->icmp_code = 0;
	ih->icmp_cksum = 0;
	ih->icmp_ident = rte_cpu_to_be_16(0x1234);
	ih->icmp_seq_nb = rte_cpu_to_be_16(7);
	for (i = 0; i < len; i++)
		((u8_t *)(ih + 1))[i] = (u8_t)i;
	if (IP_IS_V6(peer))
		ih->icmp_cksum = test_transport_cksum(p, proto, sizeof(*ih) + len, peer, local);
	else
		ih->icmp_cksum = inet_chksum(ih, sizeof(*ih) + len);
	return p;
}

static void echo(const ip_addr_t *peer, const ip_addr_t *local, u16_t len)
{
	struct rte_mbuf *m;
	struct rte_icmp_hdr *ih;
	u16_t hlen = IP_IS_V6(peer) ? IP6_HLEN : IP_HLEN, i;
	unsigned before = harness_mbufs_in_use();

	test_ip_input(&tn, echo_request(peer, local, len));
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "reply transmitted");
	TEST_ASSERT_EQ(rte_pktmbuf_pkt_len(m), hlen + 8 + len, "reply length");
	ih = rte_pktmbuf_mtod_offset(m, struct rte_icmp_hdr *, hlen);
	TEST_ASSERT_EQ(ih->icmp_type, IP_IS_V6(peer) ? ICMP6_TYPE_EREP : ICMP_ER, "echo reply");
	TEST_ASSERT_EQ(ih->icmp_ident, rte_cpu_to_be_16(0x1234), "identifier kept");
	TEST_ASSERT_EQ(ih->icmp_seq_nb, rte_cpu_to_be_16(7), "sequence kept");
	for (i = 0; i < len; i++)
		if (((u8_t *)(ih + 1))[i] != (u8_t)i)
			break;
	TEST_ASSERT_EQ(i, len, "payload echoed");
	if (IP_IS_V6(peer)) {
		struct rte_ipv6_hdr *iph = rte_pktmbuf_mtod(m, struct rte_ipv6_hdr *);

		TEST_ASSERT(memcmp(&iph->dst_addr, ip_2_ip6(peer)->addr, 16) == 0, "to the peer");
		TEST_ASSERT(memcmp(&iph->src_addr, ip_2_ip6(local)->addr, 16) == 0, "from us");
		TEST_ASSERT_EQ(test_transport_cksum(m, IP6_NEXTH_ICMP6, 8 + len, local, peer), 0,
			       "reply checksum");
	} else {
		struct rte_ipv4_hdr *iph = rte_pktmbuf_mtod(m, struct rte_ipv4_hdr *);

		TEST_ASSERT_EQ(iph->dst_addr, ip4_addr_get_u32(ip_2_ip4(peer)), "to the peer");
		TEST_ASSERT_EQ(iph->src_addr, ip4_addr_get_u32(ip_2_ip4(local)), "from us");
		TEST_ASSERT_EQ(rte_ipv4_cksum(iph), 0, "IP checksum");
		TEST_ASSERT_EQ(inet_chksum(ih, 8 + len), 0, "reply checksum");
	}
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "one reply");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

static void test_icmp_echo_ipv4(void)
{
	echo(&peer4, &tn.ip, 56);
	echo(&peer4, &tn.ip, 1400);
}

static void test_icmp_echo_ipv6(void)
{
	echo(&peer6, &tn.ip6, 56);
	echo(&peer6, &tn.ip6, 1400);
}

/* :: is a source only for DAD: an echo request from it to our
   solicited-node group gets no answer (nothing is sent to ::, nothing
   waits in the neighbor cache for it). */
static void test_icmp6_echo_from_unspecified(void)
{
	ip_addr_t any, snm;
	unsigned before = harness_mbufs_in_use();

	test_ipaddr(&any, "::");
	test_ipaddr(&snm, "ff02::1:ff00:1");	/* fc00:5::1's group */
	test_ip_input(&tn, echo_request(&any, &snm, 8));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "no reply");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "nothing queued");
}

/* RFC 4291 2.5.3: the loopback address never appears outside a node.  A
   packet from ::1 on the wire is dropped, not answered to ::1; one to ::1
   is nobody's. */
static void test_icmp6_loopback_from_the_wire(void)
{
	uint64_t drop = dpip_stats.ip6.drop;
	unsigned before = harness_mbufs_in_use();
	ip_addr_t lo;

	test_ipaddr(&lo, "::1");
	test_ip_input(&tn, echo_request(&lo, &tn.ip6, 8));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "from ::1: no reply");
	TEST_ASSERT_EQ(dpip_stats.ip6.drop, drop + 1, "dropped");
	test_ip_input(&tn, echo_request(&peer6, &lo, 8));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "to ::1: no reply");
	TEST_ASSERT_EQ(dpip_stats.ip6.drop, drop + 2, "dropped");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

static void test_icmp_bad_checksum_dropped(void)
{
	struct rte_mbuf *p = echo_request(&peer4, &tn.ip, 16);

	rte_pktmbuf_mtod_offset(p, u8_t *, IP_HLEN + 8)[0] ^= 0xff;
	test_ip_input(&tn, p);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "no reply to a corrupt request");
}

/* Not a reflector: an echo to a broadcast or multicast address is
   discarded (RFC 1122 3.2.2.6 MAY, as Linux and the BSDs default). */
static void test_icmp_no_echo_to_broadcast(void)
{
	ip_addr_t bc, mc;

	test_ipaddr(&bc, "192.168.5.255");
	test_ipaddr(&mc, "224.0.0.1");
	test_ip_input(&tn, echo_request(&peer4, &bc, 56));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "no reply to a broadcast echo");
	test_ip_input(&tn, echo_request(&peer4, &mc, 56));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "no reply to a multicast echo");
}

/* UDP to a port nobody listens on draws destination unreachable / port,
   quoting the offending datagram. */
static void port_unreachable(const ip_addr_t *peer, const ip_addr_t *local)
{
	struct rte_mbuf *m;
	u16_t hlen = IP_IS_V6(peer) ? IP6_HLEN : IP_HLEN, len;
	u8_t *icmp;
	struct udp_hdr *quoted;

	test_ip_input(&tn, test_udp_packet(peer, 4444, local, 9999, "nobody", 6));
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "ICMP error sent");
	icmp = rte_pktmbuf_mtod_offset(m, u8_t *, hlen);
	len = (u16_t)(rte_pktmbuf_pkt_len(m) - hlen);
	if (IP_IS_V6(peer)) {
		TEST_ASSERT_EQ(icmp[0], ICMP6_TYPE_DUR, "destination unreachable");
		TEST_ASSERT_EQ(icmp[1], ICMP6_DUR_PORT, "port");
		TEST_ASSERT_EQ(test_transport_cksum(m, IP6_NEXTH_ICMP6, len, local, peer), 0, "checksum");
	} else {
		TEST_ASSERT_EQ(icmp[0], ICMP_DUR, "destination unreachable");
		TEST_ASSERT_EQ(icmp[1], ICMP_DUR_PORT, "port");
		TEST_ASSERT_EQ(inet_chksum(icmp, len), 0, "checksum");
	}
	/* type, code, checksum, unused, then the original IP header + 8 */
	quoted = (struct udp_hdr *)(icmp + 8 + hlen);
	TEST_ASSERT_EQ(rte_be_to_cpu_16(quoted->dest), 9999, "quotes the original datagram");
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "one error");
}

static void test_icmp_port_unreachable_ipv4(void)
{
	port_unreachable(&peer4, &tn.ip);
}

static void test_icmp_port_unreachable_ipv6(void)
{
	port_unreachable(&peer6, &tn.ip6);
}

/* Nor to a source that is no host (RFC 1122 3.2.2): ip4_input drops a
   datagram from 0.0.0.0 like the other non-unique sources. */
static void test_icmp_no_error_to_unspecified_source(void)
{
	ip_addr_t any4;

	test_ipaddr(&any4, "0.0.0.0");
	test_ip_input(&tn, test_udp_packet(&any4, 4444, &tn.ip, 9999, "nobody", 6));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "no port unreachable to 0.0.0.0");
}

/* An error is never originated for a frame that was a link-layer
   broadcast (RFC 1122 3.2.2). */
static void test_icmp_no_error_for_link_broadcast(void)
{
	struct rte_mbuf *p = test_udp_packet(&peer4, 4444, &tn.ip, 9999, "nobody", 6);
	struct rte_ether_hdr *eth;

	p = test_eth_frame(p, &tn.netif, RTE_ETHER_TYPE_IPV4, 0);
	eth = rte_pktmbuf_mtod(p, struct rte_ether_hdr *);
	memset(&eth->dst_addr, 0xff, 6);
	ethernet_input(p, &tn.netif);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "no port unreachable for a broadcast frame");
	TEST_ASSERT_EQ(ethernet_rx_broadcast, 0, "not left set for input without a frame");
}

/* An unknown protocol draws protocol unreachable, unless the datagram
   went to a broadcast or multicast address (RFC 1122 3.2.2). */
static void test_icmp_protocol_unreachable(void)
{
	ip_addr_t bc, mc;
	struct rte_mbuf *m;

	test_ipaddr(&bc, "192.168.5.255");
	test_ipaddr(&mc, "224.0.0.1");
	test_ip_input(&tn, test_ip_packet(&peer4, &tn.ip, 253, 8, NULL));
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "ICMP error sent");
	TEST_ASSERT_EQ(rte_pktmbuf_mtod_offset(m, u8_t *, IP_HLEN)[0], ICMP_DUR, "destination unreachable");
	TEST_ASSERT_EQ(rte_pktmbuf_mtod_offset(m, u8_t *, IP_HLEN)[1], ICMP_DUR_PROTO, "protocol");
	rte_pktmbuf_free(m);
	test_ip_input(&tn, test_ip_packet(&peer4, &bc, 253, 8, NULL));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "none about a broadcast");
	test_ip_input(&tn, test_ip_packet(&peer4, &mc, 253, 8, NULL));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "none about a multicast");
}

/* Nor about a packet to an IPv6 multicast group in a unicast frame (RFC
   4443 2.4(e.3)), but for Parameter Problem code 2, which an option's
   action bits 10 ask for even then (RFC 8200 4.2). */
static void test_icmp6_no_error_for_multicast_destination(void)
{
	ip_addr_t allnodes;
	struct rte_mbuf *m;
	u8_t *h;
	unsigned before = harness_mbufs_in_use();

	test_ipaddr(&allnodes, "ff02::1");
	m = test_ip_packet(&peer6, &allnodes, IP6_NEXTH_ROUTING, 8, (void **)&h);
	memcpy(h, (u8_t[]){ IP6_NEXTH_NONE, 0, 255, 1, 0, 0, 0, 0 }, 8);	/* unknown type */
	test_ip_input(&tn, m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "no error about the routing header");

	m = test_ip_packet(&peer6, &allnodes, 254, 8, (void **)&h);
	memset(h, 0, 8);
	test_ip_input(&tn, m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "no error about the next header");

	m = test_ip_packet(&peer6, &allnodes, IP6_NEXTH_DESTOPTS, 8, (void **)&h);
	memcpy(h, (u8_t[]){ IP6_NEXTH_NONE, 0, 0x80, 4, 0, 0, 0, 0 }, 8);
	test_ip_input(&tn, m);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "an error about the option");
	h = rte_pktmbuf_mtod_offset(m, u8_t *, IP6_HLEN);
	TEST_ASSERT_EQ(h[0], ICMP6_TYPE_PP, "parameter problem");
	TEST_ASSERT_EQ(h[1], ICMP6_PP_OPTION, "unrecognized option");
	rte_pktmbuf_free(m);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* An echo request to dst behind an 8-byte extension header of type nh,
   {ICMPv6, length 0, b[0..5]}; checks that the answer is an ICMPv6
   message of the given type (Parameter Problem: code and pointer), or
   that there is none for type 0. */
static void behind(const ip_addr_t *dst, u8_t nh, const u8_t *b, u8_t type,
		   u8_t code, u32_t pointer)
{
	unsigned before = harness_mbufs_in_use();
	struct rte_mbuf *m = echo_request(&peer6, dst, 8);
	struct rte_ipv6_hdr *iph;
	u8_t *h;

	iph = (struct rte_ipv6_hdr *)rte_pktmbuf_prepend(m, 8);
	TEST_ASSERT(iph != NULL, "headroom for the extension header");
	memmove(iph, (u8_t *)iph + 8, IP6_HLEN);
	h = (u8_t *)(iph + 1);
	h[0] = iph->proto;
	h[1] = 0;
	memcpy(h + 2, b, 6);
	iph->proto = nh;
	iph->payload_len = rte_cpu_to_be_16(rte_be_to_cpu_16(iph->payload_len) + 8);
	test_ip_input(&tn, m);
	m = test_netif_pop_tx(&tn);
	if (type == 0) {
		TEST_ASSERT(m == NULL, "nothing sent");
	} else {
		TEST_ASSERT(m != NULL, "an answer");
		h = rte_pktmbuf_mtod_offset(m, u8_t *, IP6_HLEN);
		TEST_ASSERT_EQ(h[0], type, "answer type");
		if (type == ICMP6_TYPE_PP) {
			TEST_ASSERT_EQ(h[1], code, "parameter problem code");
			TEST_ASSERT_EQ(rte_be_to_cpu_32(*(u32_t *)(h + 4)), pointer,
				       "parameter problem pointer");
		}
		rte_pktmbuf_free(m);
		TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "one answer");
	}
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* No option and no routing type is implemented: an option acts by its
   type's top two bits (RFC 8200 4.2), a routing header with segments
   left draws a Parameter Problem at its type (4.4). */
static void test_icmp6_extension_headers(void)
{
	static const u8_t opts[] = { IP6_NEXTH_HOPBYHOP, IP6_NEXTH_DESTOPTS };
	ip_addr_t allnodes;
	unsigned i;

	test_ipaddr(&allnodes, "ff02::1");
	for (i = 0; i < RTE_DIM(opts); i++) {
		/* PadN, then an option to skip */
		behind(&tn.ip6, opts[i], (u8_t[]){ 1, 0, 0x1e, 2, 0, 0 },
		       ICMP6_TYPE_EREP, 0, 0);
		behind(&tn.ip6, opts[i], (u8_t[]){ 0x5e, 4, 0, 0, 0, 0 }, 0, 0, 0);
		/* Pad1, then an option to report */
		behind(&tn.ip6, opts[i], (u8_t[]){ 0, 0x9e, 3, 0, 0, 0 },
		       ICMP6_TYPE_PP, ICMP6_PP_OPTION, IP6_HLEN + 3);
		behind(&allnodes, opts[i], (u8_t[]){ 0xde, 4, 0, 0, 0, 0 }, 0, 0, 0);
		/* Jumbo Payload and Home Address are not implemented either */
		behind(&tn.ip6, opts[i], (u8_t[]){ 0xc2, 4, 0, 0, 0, 0 },
		       ICMP6_TYPE_PP, ICMP6_PP_OPTION, IP6_HLEN + 2);
		behind(&tn.ip6, opts[i], (u8_t[]){ 0xc9, 4, 0, 0, 0, 0 },
		       ICMP6_TYPE_PP, ICMP6_PP_OPTION, IP6_HLEN + 2);
		/* a type in the last byte has no room for its length: ignored */
		behind(&tn.ip6, opts[i], (u8_t[]){ 1, 3, 0, 0, 0, 0x9e },
		       ICMP6_TYPE_EREP, 0, 0);
	}
	behind(&tn.ip6, IP6_NEXTH_ROUTING, (u8_t[]){ 2, 1, 0, 0, 0, 0 },
	       ICMP6_TYPE_PP, ICMP6_PP_FIELD, IP6_HLEN + 2);
	behind(&tn.ip6, IP6_NEXTH_ROUTING, (u8_t[]){ 3, 1, 0, 0, 0, 0 },
	       ICMP6_TYPE_PP, ICMP6_PP_FIELD, IP6_HLEN + 2);
	behind(&tn.ip6, IP6_NEXTH_ROUTING, (u8_t[]){ 2, 0, 0, 0, 0, 0 },
	       ICMP6_TYPE_EREP, 0, 0);
}

static void fenced_free(void *buf, void *shinfo)
{
	free(buf);
	free(shinfo);
}

/* An mbuf whose data ends where a malloc() block does, for ASan to see a
   read past it: in a pool buffer that lands in the tailroom, unnoticed. */
static struct rte_mbuf *fenced_packet(const void *data, u16_t len)
{
	struct rte_mbuf_ext_shared_info *shinfo = malloc(sizeof(*shinfo));
	struct rte_mbuf *m = rte_pktmbuf_alloc(unit_pktmbuf_pool);
	u16_t buf_len = RTE_PKTMBUF_HEADROOM + len;
	void *buf = malloc(buf_len);

	shinfo->free_cb = fenced_free;
	shinfo->fcb_opaque = shinfo;
	rte_mbuf_ext_refcnt_set(shinfo, 1);
	rte_pktmbuf_attach_extbuf(m, buf, RTE_BAD_IOVA, buf_len, shinfo);
	rte_pktmbuf_reset_headroom(m);
	memcpy(rte_pktmbuf_append(m, len), data, len);
	return m;
}

/* A packet cut short is dropped before anything past its end is read: the
   fields of a base header that is not all there, the length of an
   extension header with a single byte.  What a frame carries behind the
   packet is trimmed, more than 64 KB of it too, and the largest payload
   there is comes through whole. */
static void test_ip6_truncated(void)
{
	static u8_t big[66000];
	uint64_t lenerr = dpip_stats.ip6.lenerr, icmp6 = dpip_stats.icmp6.recv;
	unsigned before = harness_mbufs_in_use();
	struct rte_mbuf *m = test_ip_packet(&peer6, &tn.ip6, IP6_NEXTH_HOPBYHOP, 1, NULL);
	struct dpip_ip6_hdr *ip6hdr;
	struct udp_hdr *uh;
	u8_t pkt[IP6_HLEN + 1];
	u32_t len;

	memcpy(pkt, rte_pktmbuf_mtod(m, void *), IP6_HLEN);
	pkt[IP6_HLEN] = IP6_NEXTH_NONE;
	rte_pktmbuf_free(m);
	ip6_input(fenced_packet(pkt, 1), &tn.netif);
	TEST_ASSERT_EQ(dpip_stats.ip6.lenerr, lenerr + 1, "one byte: dropped");
	ip6_input(fenced_packet(pkt, IP6_HLEN - 1), &tn.netif);
	TEST_ASSERT_EQ(dpip_stats.ip6.lenerr, lenerr + 2, "a byte short of the header: dropped");
	ip6_input(fenced_packet(pkt, IP6_HLEN + 1), &tn.netif);
	TEST_ASSERT_EQ(dpip_stats.ip6.lenerr, lenerr + 3, "one byte of an options header: dropped");

	/* an echo request followed by more than 16 bits can count */
	m = echo_request(&peer6, &tn.ip6, 8);
	len = rte_pktmbuf_pkt_len(m);
	rte_pktmbuf_chain(m, test_mbuf_chain(big, sizeof(big)));
	ip6_input(m, &tn.netif);
	TEST_ASSERT_EQ(dpip_stats.icmp6.recv, icmp6 + 1, "64 KB behind the payload: delivered");
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL && rte_pktmbuf_pkt_len(m) == len, "and answered without them");
	rte_pktmbuf_free(m);

	/* the largest payload there is, for a port nobody listens on */
	m = test_udp_packet(&peer6, 4444, &tn.ip6, 9999, NULL, 0);
	rte_pktmbuf_chain(m, test_mbuf_chain(big, 0xffff - UDP_HLEN));
	ip6hdr = rte_pktmbuf_mtod(m, struct dpip_ip6_hdr *);
	uh = (struct udp_hdr *)(ip6hdr + 1);
	IP6H_PLEN_SET(ip6hdr, 0xffff);
	uh->len = RTE_BE16(0xffff);
	uh->chksum = 0;
	uh->chksum = test_transport_cksum(m, IP6_NEXTH_UDP, 0xffff, &peer6, &tn.ip6);
	ip6_input(m, &tn.netif);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL && rte_pktmbuf_mtod_offset(m, u8_t *, IP6_HLEN)[0] == ICMP6_TYPE_DUR,
		    "65575 bytes, none to trim: delivered whole");
	rte_pktmbuf_free(m);
	TEST_ASSERT_EQ(dpip_stats.ip6.lenerr, lenerr + 3, "no length error");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* Neighbour solicitation for our address from src to dst, opts after the
   header. */
static struct rte_mbuf *solicitation(const ip_addr_t *src, const ip_addr_t *dst,
				     const u8_t *opts, u16_t optlen)
{
	struct ns_header *ns;
	u16_t len = sizeof(*ns) + optlen;
	struct rte_mbuf *p = test_ip_packet(src, dst, IP6_NEXTH_ICMP6, len, (void **)&ns);

	test_ip_set_ttl(p, 255);
	memset(ns, 0, sizeof(*ns));
	ns->type = ICMP6_TYPE_NS;
	memcpy(&ns->target_address, ip_2_ip6(&tn.ip6)->addr, 16);
	if (optlen)
		memcpy(ns + 1, opts, optlen);
	ns->chksum = test_transport_cksum(p, IP6_NEXTH_ICMP6, len, src, dst);
	return p;
}

/* An advertisement went out with these flags, to dst. */
static int advertised(u8_t flags, const ip_addr_t *dst)
{
	struct rte_mbuf *m = test_netif_pop_tx(&tn);
	struct na_header *na;
	int ok;

	if (m == NULL)
		return 0;
	na = rte_pktmbuf_mtod_offset(m, struct na_header *, IP6_HLEN);
	ok = na->type == ICMP6_TYPE_NA && na->flags == flags &&
	     memcmp(&rte_pktmbuf_mtod(m, struct rte_ipv6_hdr *)->dst_addr,
		    ip_2_ip6(dst)->addr, 16) == 0;
	rte_pktmbuf_free(m);
	return ok;
}

static struct rte_ether_addr sent_to;

static err_t note_dst(struct netif *netif, struct rte_mbuf *p)
{
	(void)netif;
	sent_to = rte_pktmbuf_mtod(p, struct rte_ether_hdr *)->dst_addr;
	return ERR_OK;
}

/* The link-layer address a datagram to dst is sent to, NULL while its next
   hop is being resolved; the datagram is not captured, solicitations are. */
static const u8_t *next_hop(const ip_addr_t *dst)
{
	struct rte_mbuf *m = test_udp_packet(&tn.ip6, 9, dst, 9, "x", 1);
	netif_linkoutput_fn linkoutput = tn.netif.linkoutput;

	memset(&sent_to, 0, sizeof(sent_to));
	tn.netif.linkoutput = note_dst;
	ethip6_output(&tn.netif, m, ip_2_ip6(dst));
	tn.netif.linkoutput = linkoutput;
	rte_pktmbuf_free(m);
	return rte_is_zero_ether_addr(&sent_to) ? NULL : sent_to.addr_bytes;
}

/* netif_add_ip6_address: static, so preferred at once (no DAD) and not
   deprecated, which would lose source selection to any SLAAC address */
static void test_icmp6_static_address_preferred(void)
{
	s8_t i = netif_get_ip6_addr_match(&tn.netif, ip_2_ip6(&tn.ip6));

	TEST_ASSERT(i > 0, "address added");
	TEST_ASSERT_EQ(netif_ip6_addr_state(&tn.netif, i), IP6_ADDR_PREFERRED, "preferred");
}

/* Neighbour solicitation for our address: answered with a solicited,
   overriding advertisement carrying our link-layer address. */
static void test_icmp6_neighbor_solicitation(void)
{
	static const u8_t sllao[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 2, 2, 2, 2, 2 };
	static const u8_t zero_length[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 0, 2, 2, 2, 2, 2, 2 };
	/* a Nonce (RFC 3971), as Linux puts in its DAD probes (RFC 7527) */
	static const u8_t nonce[8] = { 14, 1, 1, 2, 3, 4, 5, 6 };
	static const u8_t nonce_sllao[16] = { 14, 1, 1, 2, 3, 4, 5, 6,
					      ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 2, 2, 2, 2, 3 };
	ip_addr_t snm, any, allnodes, peer3;
	struct lladdr_option *opt;
	struct na_header *na;
	struct rte_mbuf *m;
	const u8_t *hw;

	/* solicited-node multicast address of fc00:5::1 */
	test_ipaddr(&snm, "ff02::1:ff00:1");
	test_ip_input(&tn, solicitation(&peer6, &snm, sllao, sizeof(sllao)));

	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "advertisement sent");
	na = rte_pktmbuf_mtod_offset(m, struct na_header *, IP6_HLEN);
	TEST_ASSERT_EQ(na->type, ICMP6_TYPE_NA, "neighbor advertisement");
	TEST_ASSERT_EQ(na->flags, ND6_FLAG_SOLICITED | ND6_FLAG_OVERRIDE, "solicited, override");
	TEST_ASSERT(memcmp(&na->target_address, ip_2_ip6(&tn.ip6)->addr, 16) == 0, "our address");
	opt = (struct lladdr_option *)(na + 1);
	TEST_ASSERT_EQ(opt->type, ND6_OPTION_TYPE_TARGET_LLADDR, "target link-layer option");
	TEST_ASSERT(memcmp(opt->addr, tn.netif.hwaddr, 6) == 0, "our MAC");
	TEST_ASSERT(memcmp(&rte_pktmbuf_mtod(m, struct rte_ipv6_hdr *)->dst_addr,
			   ip_2_ip6(&peer6)->addr, 16) == 0, "unicast to the solicitor");
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "one advertisement");

	/* as a router (forwarding on) the advertisement says so */
	ip_set_forwarding(1);
	test_ip_input(&tn, solicitation(&peer6, &snm, sllao, sizeof(sllao)));
	ip_set_forwarding(0);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "advertisement sent (router)");
	na = rte_pktmbuf_mtod_offset(m, struct na_header *, IP6_HLEN);
	TEST_ASSERT_EQ(na->flags, ND6_FLAG_SOLICITED | ND6_FLAG_OVERRIDE | ND6_FLAG_ROUTER, "router flag");
	rte_pktmbuf_free(m);

	/* the source link-layer option is a must only in a multicast
	   solicitation (RFC 4861 4.3) */
	test_ip_input(&tn, solicitation(&peer6, &tn.ip6, NULL, 0));
	TEST_ASSERT(advertised(ND6_FLAG_SOLICITED | ND6_FLAG_OVERRIDE, &peer6),
		    "unicast, no link-layer option: answered");
	test_ip_input(&tn, solicitation(&peer6, &snm, NULL, 0));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "multicast, no link-layer option: dropped");

	/* an option of length zero is malformed (RFC 4861 7.1.1) */
	test_ip_input(&tn, solicitation(&peer6, &tn.ip6, zero_length, sizeof(zero_length)));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "zero-length option: dropped");

	/* a DAD probe for our address is answered to all nodes (RFC 4862
	   5.4.3): options other than the source link-layer one are fine */
	test_ipaddr(&any, "::");
	test_ipaddr(&allnodes, "ff02::1");
	test_ip_input(&tn, solicitation(&any, &snm, nonce, sizeof(nonce)));
	TEST_ASSERT(advertised(ND6_FLAG_OVERRIDE, &allnodes), "DAD probe with a nonce: defended");
	test_ip_input(&tn, solicitation(&any, &snm, zero_length, sizeof(zero_length)));
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "DAD probe, zero-length option: dropped");

	/* options come in any order (RFC 4861 4.6) */
	test_ipaddr(&peer3, "fc00:5::3");
	test_ip_input(&tn, solicitation(&peer3, &snm, nonce_sllao, sizeof(nonce_sllao)));
	TEST_ASSERT(advertised(ND6_FLAG_SOLICITED | ND6_FLAG_OVERRIDE, &peer3),
		    "link-layer option second: answered");
	hw = next_hop(&peer3);
	TEST_ASSERT(hw != NULL, "solicitor cached");
	TEST_ASSERT(memcmp(hw, nonce_sllao + 10, 6) == 0, "at the address the option gives");
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "nothing else sent");
}

static struct nd6_neighbor_cache_entry *neighbor(const ip_addr_t *addr);

/* A netif that is down receives nothing.  By the weak host model it
   took what came for another netif's address, and an echo request was
   answered through it. */
static void test_ip_input_netif_down(void)
{
	static struct test_netif tn2;
	unsigned before = harness_mbufs_in_use();
	u32_t tx;

	test_netif_add(&tn2, "192.168.8.1", "255.255.255.0");
	test_netif_add_ip6(&tn2, "fc00:8::1");
	netif_set_default(&tn.netif);
	test_netif_drop_tx(&tn2);

	netif_set_down(&tn.netif);
	tx = tn.tx_calls + tn2.tx_calls;
	test_ip_input(&tn, echo_request(&peer4, &tn2.ip, 8));
	test_ip_input(&tn, echo_request(&peer6, &tn2.ip6, 8));
	tx = tn.tx_calls + tn2.tx_calls - tx;
	netif_set_up(&tn.netif);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(tx, 0, "down: no echo reply for the other netif's addresses");

	tx = tn.tx_calls + tn2.tx_calls;
	test_ip_input(&tn, echo_request(&peer4, &tn2.ip, 8));
	test_ip_input(&tn, echo_request(&peer6, &tn2.ip6, 8));
	TEST_ASSERT_EQ(tn.tx_calls + tn2.tx_calls - tx, 2, "up again: both answered");
	test_netif_drop_tx(&tn);
	test_netif_drop_tx(&tn2);
	nd6_cleanup_netif(&tn.netif);
	test_netif_remove(&tn2);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* As ARP: a netif taken down neither answers for its addresses nor learns
   neighbors, and nobody's link-layer address is a group address or zero
   (believed, every frame for that neighbor would go to all). */
static void test_icmp6_nd_down_and_group_lladdr(void)
{
	static const u8_t sllao[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 2, 2, 2, 2, 9 };
	static const u8_t bad[][8] = {
		{ ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
		{ ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 0x33, 0x33, 0, 0, 0, 1 },
		{ ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 0, 0, 0, 0, 0, 0 },
	};
	unsigned before = harness_mbufs_in_use(), i;
	ip_addr_t snm, nbr;
	u32_t tx;

	test_ipaddr(&snm, "ff02::1:ff00:1");
	test_ipaddr(&nbr, "fc00:5::77");

	netif_set_down(&tn.netif);
	tx = tn.tx_calls;
	test_ip_input(&tn, solicitation(&nbr, &snm, sllao, sizeof(sllao)));
	tx = tn.tx_calls - tx;
	i = neighbor(&nbr) != NULL;
	netif_set_up(&tn.netif);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(tx, 0, "no advertisement from a down netif");
	TEST_ASSERT(!i, "nothing learned on a down netif");

	for (i = 0; i < RTE_DIM(bad); i++) {
		test_ip_input(&tn, solicitation(&nbr, &snm, bad[i], sizeof(bad[i])));
		TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "such a solicitor is not answered");
		TEST_ASSERT(neighbor(&nbr) == NULL, "nor cached");
	}
	test_ip_input(&tn, solicitation(&nbr, &snm, sllao, sizeof(sllao)));
	TEST_ASSERT(advertised(ND6_FLAG_SOLICITED | ND6_FLAG_OVERRIDE, &nbr), "a real one is");
	TEST_ASSERT(neighbor(&nbr) != NULL, "and cached");

	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* Another node probing our tentative address: neither may have it (RFC
   4862 5.4.3), the probe reaching us through the solicited-node group
   joined while tentative (5.4.2). */
static void test_icmp6_dad_simultaneous(void)
{
	s8_t idx = netif_get_ip6_addr_match(&tn.netif, ip_2_ip6(&tn.ip6));
	ip_addr_t snm, any;
	u8_t state;

	test_ipaddr(&snm, "ff02::1:ff00:1");
	test_ipaddr(&any, "::");
	netif_ip6_addr_set_state(&tn.netif, idx, IP6_ADDR_TENTATIVE);
	test_ip_input(&tn, solicitation(&any, &snm, NULL, 0));
	state = netif_ip6_addr_state(&tn.netif, idx);
	netif_ip6_addr_set_state(&tn.netif, idx, IP6_ADDR_PREFERRED);
	TEST_ASSERT_EQ(state, IP6_ADDR_DUPLICATED, "ours is a duplicate");
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "nothing sent");
}

/* ---- errors coming in -------------------------------------------------- */

static struct { int errors; } urx;

static void udp_cb(void *arg, struct udp_pcb *pcb, struct rte_mbuf *p,
		   const ip_addr_t *addr, u16_t port)
{
	(void)arg; (void)pcb; (void)addr; (void)port;
	if (p == NULL) {
		urx.errors++;
		return;
	}
	rte_pktmbuf_free(p);
}

static err_t connected_cb(void *arg, struct tcp_pcb *pcb, err_t err)
{
	struct test_app *app = arg;

	(void)pcb;
	app->connected++;
	return err;
}

/* ICMP error (type, code, and the 32-bit field after the checksum: MTU,
   pointer) from the peer, quoting the packet we transmitted (m, left to
   the caller). */
static struct rte_mbuf *error_about_field(const ip_addr_t *peer, const ip_addr_t *local,
					  const struct rte_mbuf *m, u8_t type, u8_t code,
					  u32_t field)
{
	u16_t hlen = IP_IS_V6(peer) ? IP6_HLEN : IP_HLEN, qlen = hlen + 8;
	u8_t proto = IP_IS_V6(peer) ? IP6_NEXTH_ICMP6 : IP_PROTO_ICMP;
	u8_t *icmp;
	struct rte_mbuf *p = test_ip_packet(peer, local, proto, 8 + qlen, (void **)&icmp);

	memset(icmp, 0, 8);
	icmp[0] = type;
	icmp[1] = code;
	*(rte_be32_t *)(icmp + 4) = rte_cpu_to_be_32(field);
	pbuf_copy_partial(m, icmp + 8, qlen, 0);
	if (IP_IS_V6(peer))
		*(u16_t *)(icmp + 2) = test_transport_cksum(p, proto, 8 + qlen, peer, local);
	else
		*(u16_t *)(icmp + 2) = inet_chksum(icmp, 8 + qlen);
	return p;
}

static struct rte_mbuf *error_about(const ip_addr_t *peer, const ip_addr_t *local,
				    const struct rte_mbuf *m, u8_t type, u8_t code)
{
	return error_about_field(peer, local, m, type, code, 0);
}

static struct rte_mbuf *unreach_about(const ip_addr_t *peer, const ip_addr_t *local,
				      const struct rte_mbuf *m, u8_t code)
{
	return error_about(peer, local, m, IP_IS_V6(peer) ? ICMP6_TYPE_DUR : ICMP_DUR, code);
}

/* RFC 1122 4.2.3.9: a hard error ends a connection attempt, a soft one
   does not. */
static void unreach_and_connect(const ip_addr_t *peer, const ip_addr_t *local,
				u8_t hard, u8_t soft)
{
	static struct test_app app;
	struct tcp_pcb *pcb;
	struct rte_mbuf *m;

	memset(&app, 0, sizeof(app));
	pcb = tcp_new_ip_type(IP_GET_TYPE(peer));
	test_app_attach(&app, pcb);
	TEST_ASSERT_EQ(tcp_connect(pcb, peer, 7777, connected_cb), ERR_OK, "connect");
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "SYN sent");
	test_ip_input(&tn, unreach_about(peer, local, m, soft));
	TEST_ASSERT_EQ(app.err_calls, 0, "soft error: attempt goes on");
	TEST_ASSERT(app.pcb != NULL && app.pcb->state == SYN_SENT, "still connecting");

	{
		/* a hard error with a bad checksum is no error at all */
		struct rte_mbuf *bad = unreach_about(peer, local, m, hard);
		u16_t hlen = IP_IS_V6(peer) ? IP6_HLEN : IP_HLEN;

		rte_pktmbuf_mtod_offset(bad, u8_t *, hlen + 2)[0] ^= 0x55;
		test_ip_input(&tn, bad);
		TEST_ASSERT_EQ(app.err_calls, 0, "corrupt error ignored");

		/* RFC 5927 4.1: one quoting another sequence number is forged */
		rte_pktmbuf_mtod_offset(m, u8_t *, hlen + 4)[0] ^= 0x80;
		bad = unreach_about(peer, local, m, hard);
		rte_pktmbuf_mtod_offset(m, u8_t *, hlen + 4)[0] ^= 0x80;
		test_ip_input(&tn, bad);
		TEST_ASSERT_EQ(app.err_calls, 0, "error quoting another sequence ignored");
		TEST_ASSERT(app.pcb != NULL && app.pcb->state == SYN_SENT, "still connecting");
	}

	test_ip_input(&tn, unreach_about(peer, local, m, hard));
	rte_pktmbuf_free(m);
	TEST_ASSERT_EQ(app.err_calls, 1, "hard error: attempt aborted");
	TEST_ASSERT_EQ(app.last_err, ERR_ABRT, "reported as abort");
	TEST_ASSERT(app.pcb == NULL && app.connected == 0, "never connected");
	test_netif_drop_tx(&tn);
	TEST_ASSERT(tcp_pcbs_sane(), "lists consistent");
}

static void test_icmp_unreach_connect_ipv4(void)
{
	unreach_and_connect(&peer4, &tn.ip, ICMP_DUR_PORT, ICMP_DUR_HOST);
}

static void test_icmp_unreach_connect_ipv6(void)
{
	unreach_and_connect(&peer6, &tn.ip6, ICMP6_DUR_PORT, ICMP6_DUR_ADDRESS);
}

/* RFC 1122 4.1.3.3: a connected UDP pcb hears about the error. */
static void unreach_and_udp(const ip_addr_t *peer, const ip_addr_t *local)
{
	struct udp_pcb *pcb = udp_new_ip_type(IPADDR_TYPE_ANY), *other = udp_new_ip_type(IPADDR_TYPE_ANY);
	struct rte_mbuf *p, *m;

	memset(&urx, 0, sizeof(urx));
	udp_bind(pcb, IP_ANY_TYPE, 4444);
	udp_connect(pcb, peer, 7777);
	udp_recv(pcb, udp_cb, NULL);
	udp_bind(other, IP_ANY_TYPE, 4445);	/* unconnected: hears nothing */
	udp_recv(other, udp_cb, NULL);
	p = pbuf_alloc(4);
	memcpy(rte_pktmbuf_mtod(p, void *), "ping", 4);
	TEST_ASSERT_EQ(udp_send(pcb, p), ERR_OK, "send");
	rte_pktmbuf_free(p);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "datagram sent");
	test_ip_input(&tn, unreach_about(peer, local, m,
					 IP_IS_V6(peer) ? ICMP6_DUR_PORT : ICMP_DUR_PORT));
	TEST_ASSERT_EQ(urx.errors, 1, "connected pcb told once");
	/* time exceeded is passed up too (RFC 1122 3.2.2.4) */
	test_ip_input(&tn, error_about(peer, local, m, IP_IS_V6(peer) ? ICMP6_TYPE_TE : ICMP_TE, 0));
	TEST_ASSERT_EQ(urx.errors, 2, "and time exceeded");
	if (IP_IS_V6(peer)) {
		/* an error type we do not know is still an error (RFC 4443 2.4(d)) */
		test_ip_input(&tn, error_about(peer, local, m, 100, 0));
		TEST_ASSERT_EQ(urx.errors, 3, "unknown ICMPv6 error type passed up");
	}
	rte_pktmbuf_free(m);
	udp_remove(pcb);
	udp_remove(other);
}

static void test_icmp_unreach_udp_ipv4(void)
{
	unreach_and_udp(&peer4, &tn.ip);
}

static void test_icmp_unreach_udp_ipv6(void)
{
	unreach_and_udp(&peer6, &tn.ip6);
}

/* The quoted addresses take the zone of the netif the error came in on. */
static void test_icmp_unreach_link_local(void)
{
	ip_addr_t ll, peer;
	s8_t idx;

	test_ipaddr(&ll, "fe80::1");
	test_ipaddr(&peer, "fe80::2");
	netif_add_ip6_address(&tn.netif, ip_2_ip6(&ll), &idx);
	ip6_addr_set_zone(ip_2_ip6(&peer), netif_get_index(&tn.netif));
	unreach_and_connect(&peer, netif_ip_addr6(&tn.netif, idx), ICMP6_DUR_PORT, ICMP6_DUR_ADDRESS);
	unreach_and_udp(&peer, netif_ip_addr6(&tn.netif, idx));
	netif_ip6_addr_set_state(&tn.netif, idx, IP6_ADDR_INVALID);
}

/* Errors are rate limited (RFC 4443 2.4(f)): a burst at a closed port
   draws at most ICMP_ERROR_RATE replies. */
static void test_icmp_error_rate_limit(void)
{
	struct rte_mbuf *m;
	int i, errors = 0;

	for (i = 0; i < 3 * ICMP_ERROR_RATE; i++)
		test_ip_input(&tn, test_udp_packet(&peer4, 4444, &tn.ip, 9999, "burst", 5));
	while ((m = test_netif_pop_tx(&tn)) != NULL) {
		errors++;
		rte_pktmbuf_free(m);
	}
	TEST_ASSERT(errors <= ICMP_ERROR_RATE, "no more than the rate");
	TEST_ASSERT(errors >= ICMP_ERROR_RATE / 2, "but most of a burst's worth");
	ip_icmp_error_rate_set(ICMP_ERROR_RATE);	/* a full bucket for the next suite */
}

/* RFC 8201: a Packet Too Big lowers the path MTU and later datagrams to
   that destination are fragmented to it; one below the IPv6 minimum, or
   above the current estimate, changes nothing. */
static void test_icmp6_packet_too_big(void)
{
	static char data[2000];
	struct udp_pcb *pcb = udp_new_ip_type(IPADDR_TYPE_V6);
	struct rte_mbuf *m, *sent;
	int frags = 0, i;

	/* sending through ND makes the destination cache entry a PTB needs */
	m = test_udp_packet(&tn.ip6, 9, &peer6, 9, "x", 1);
	TEST_ASSERT_EQ(ethip6_output(&tn.netif, m, ip_2_ip6(&peer6)), ERR_OK, "next hop");
	rte_pktmbuf_free(m);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&peer6), &tn.netif), 1500, "starts at the link MTU");

	udp_bind(pcb, IP_ANY_TYPE, 0);
	m = pbuf_alloc(1);
	TEST_ASSERT_EQ(udp_sendto(pcb, m, &peer6, 9), ERR_OK, "send");
	rte_pktmbuf_free(m);
	sent = test_netif_pop_tx(&tn);
	TEST_ASSERT(sent != NULL, "datagram sent");

	test_ip_input(&tn, error_about_field(&peer6, &tn.ip6, sent, ICMP6_TYPE_PTB, 0, 1000));
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&peer6), &tn.netif), 1500, "below 1280: ignored");
	test_ip_input(&tn, error_about_field(&peer6, &tn.ip6, sent, ICMP6_TYPE_PTB, 0, 1400));
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&peer6), &tn.netif), 1400, "lowered");
	test_ip_input(&tn, error_about_field(&peer6, &tn.ip6, sent, ICMP6_TYPE_PTB, 0, 1450));
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&peer6), &tn.netif), 1400, "never raised");
	rte_pktmbuf_free(sent);
	test_netif_drop_tx(&tn);

	m = test_mbuf_chain(data, sizeof(data));
	TEST_ASSERT_EQ(udp_sendto(pcb, m, &peer6, 9), ERR_OK, "send 2000 bytes");
	rte_pktmbuf_free(m);
	while ((sent = test_netif_pop_tx(&tn)) != NULL) {
		frags++;
		TEST_ASSERT(rte_pktmbuf_pkt_len(sent) <= 1400, "fragment fits the path MTU");
		rte_pktmbuf_free(sent);
	}
	TEST_ASSERT_EQ(frags, 2, "two fragments");

	/* RFC 8201 5.3: the estimate is tried again after a while, so one
	   forged message does not pin the destination at a small MTU */
	for (i = 0; i < DPIP_ND6_PMTU_INCREASE_TIME / ND6_TMR_INTERVAL / 2; i++)
		nd6_tmr();
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&peer6), &tn.netif), 1400,
		       "still lowered after five minutes");
	for (; i < DPIP_ND6_PMTU_INCREASE_TIME / ND6_TMR_INTERVAL; i++)
		nd6_tmr();
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&peer6), &tn.netif), 1500,
		       "the link's again after ten");
	test_netif_drop_tx(&tn);	/* neighbour probes meanwhile */

	m = pbuf_alloc(1);
	TEST_ASSERT_EQ(udp_sendto(pcb, m, &peer6, 9), ERR_OK, "send after the reset");
	rte_pktmbuf_free(m);
	sent = test_netif_pop_tx(&tn);
	TEST_ASSERT(sent != NULL, "datagram sent after the reset");
	test_ip_input(&tn, error_about_field(&peer6, &tn.ip6, sent, ICMP6_TYPE_PTB, 0, 65536 + 1400));
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&peer6), &tn.netif), 1500, "above 65535: ignored");
	test_ip_input(&tn, error_about_field(&peer6, &tn.ip6, sent, ICMP6_TYPE_PTB, 0, 9000));
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&peer6), &tn.netif), 1500, "above the link MTU: ignored");
	test_ip_input(&tn, error_about_field(&peer6, &tn.ip6, sent, ICMP6_TYPE_PTB, 0, 1400));
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&peer6), &tn.netif), 1400, "lowered again");
	rte_pktmbuf_free(sent);
	test_netif_drop_tx(&tn);
	udp_remove(pcb);
}

/* Twenty destinations used in turn: a PTB for one used a while ago still
   finds it, and the MTU is read through a pcb's hint or past a stale one. */
static void test_icmp6_packet_too_big_many_destinations(void)
{
	struct netif_hint hint = { 0 };
	unsigned before = harness_mbufs_in_use();
	ip_addr_t dst[20];
	struct rte_mbuf *m;
	char s[32];
	int i;

	for (i = 0; i < 20; i++) {
		snprintf(s, sizeof(s), "fc00:5::%x", 0x100 + i);
		test_ipaddr(&dst[i], s);
		next_hop(&dst[i]);
		nd6_tmr();
	}
	m = test_udp_packet(&tn.ip6, 9, &dst[3], 9, "x", 1);
	test_ip_input(&tn, error_about_field(&dst[3], &tn.ip6, m, ICMP6_TYPE_PTB, 0, 1400));
	rte_pktmbuf_free(m);
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&dst[3]), &tn.netif), 1400, "lowered");

	NETIF_SET_HINTS(&tn.netif, &hint);
	next_hop(&dst[3]);
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&dst[3]), &tn.netif), 1400, "through the hint");
	next_hop(&dst[4]);
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&dst[3]), &tn.netif), 1400, "past a stale hint");
	NETIF_RESET_HINTS(&tn.netif);

	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* Router advertisement from src to us: a default router for lifetime
   seconds, with the options opt. */
static struct rte_mbuf *router_advert_lifetime(const ip_addr_t *src, u16_t lifetime,
					       const void *opt, u16_t optlen)
{
	struct ra_header *ra;
	u16_t len = sizeof(*ra) + optlen;
	struct rte_mbuf *p = test_ip_packet(src, &tn.ip6, IP6_NEXTH_ICMP6, len, (void **)&ra);

	test_ip_set_ttl(p, 255);
	memset(ra, 0, sizeof(*ra));
	ra->type = ICMP6_TYPE_RA;
	ra->router_lifetime = rte_cpu_to_be_16(lifetime);
	memcpy(ra + 1, opt, optlen);
	ra->chksum = test_transport_cksum(p, IP6_NEXTH_ICMP6, len, src, &tn.ip6);
	return p;
}

static struct rte_mbuf *router_advert(const ip_addr_t *src, const void *opt, u16_t optlen)
{
	return router_advert_lifetime(src, 1800, opt, optlen);
}

static struct nd6_neighbor_cache_entry *neighbor(const ip_addr_t *addr)
{
	int i;

	for (i = 0; i < DPIP_ND6_NUM_NEIGHBORS; i++)
		if (neighbor_cache[i].state != ND6_NO_ENTRY &&
		    ip6_addr_zoneless_eq(&neighbor_cache[i].next_hop_address, ip_2_ip6(addr)))
			return &neighbor_cache[i];
	return NULL;
}

/* Drops what was sent: 1 if the last solicitation for target went to its
   solicited-node group, 0 if to target itself, -1 if there was none. */
static int solicited_multicast(const ip_addr_t *target)
{
	struct rte_mbuf *m;
	int r = -1;

	while ((m = test_netif_pop_tx(&tn)) != NULL) {
		struct ns_header *ns = rte_pktmbuf_mtod_offset(m, struct ns_header *, IP6_HLEN);

		if (ns->type == ICMP6_TYPE_NS &&
		    memcmp(&ns->target_address, ip_2_ip6(target)->addr, 16) == 0)
			r = rte_ipv6_addr_is_mcast(&rte_pktmbuf_mtod(m, struct rte_ipv6_hdr *)->dst_addr);
		rte_pktmbuf_free(m);
	}
	return r;
}

/* An advertisement for nbr, from it to dst, with the target link-layer
   address ending in mac unless that is 0. */
static struct rte_mbuf *neighbor_advert(const ip_addr_t *nbr, const ip_addr_t *dst,
					u8_t flags, u8_t mac)
{
	struct {
		struct na_header h;
		u8_t tllao[8];
	} na = { .h.type = ICMP6_TYPE_NA, .h.flags = flags,
		 .tllao = { ND6_OPTION_TYPE_TARGET_LLADDR, 1, 2, 0, 0, 0, 0, mac } };

	memcpy(&na.h.target_address, ip_2_ip6(nbr)->addr, 16);
	return test_nd_packet(nbr, dst, &na, mac ? sizeof(na) : sizeof(na.h));
}

/* A neighbour's link-layer address that changes replaces the cached one:
   from a solicitation (RFC 4861 7.2.3) or a router advertisement, which
   leaves the router to be confirmed (6.3.4), as when it gave the first. */
static void test_icmp6_neighbor_lladdr_change(void)
{
	static const u8_t sllao_a[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xa };
	static const u8_t sllao_b[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xb };
	ip_addr_t peer, router;
	struct nd6_neighbor_cache_entry *n;
	const u8_t *hw;

	test_ipaddr(&peer, "fc00:5::4");
	test_ip_input(&tn, solicitation(&peer, &tn.ip6, sllao_a, sizeof(sllao_a)));
	test_ip_input(&tn, solicitation(&peer, &tn.ip6, sllao_b, sizeof(sllao_b)));
	TEST_ASSERT(advertised(ND6_FLAG_SOLICITED | ND6_FLAG_OVERRIDE, &peer), "answered");
	TEST_ASSERT(advertised(ND6_FLAG_SOLICITED | ND6_FLAG_OVERRIDE, &peer), "answered again");
	hw = next_hop(&peer);
	TEST_ASSERT(hw != NULL && memcmp(hw, sllao_b + 2, 6) == 0, "the reply goes to its new address");

	test_ipaddr(&router, "fe80::1");
	test_ip_input(&tn, router_advert(&router, sllao_a, 8));
	n = neighbor(&router);
	TEST_ASSERT(n != NULL && memcmp(n->lladdr, sllao_a + 2, 6) == 0,
		    "router known from its advertisement");
	TEST_ASSERT_EQ(n->state, ND6_STALE, "an advertisement is no proof it can be reached");
	test_ip_input(&tn, neighbor_advert(&router, &tn.ip6, ND6_FLAG_ROUTER |
					   ND6_FLAG_SOLICITED | ND6_FLAG_OVERRIDE, 0xa));
	TEST_ASSERT_EQ(n->state, ND6_REACHABLE, "its answer to our solicitation is");
	test_ip_input(&tn, router_advert(&router, sllao_a, 8));
	TEST_ASSERT_EQ(n->state, ND6_REACHABLE, "the same address again: nothing changes");
	test_ip_input(&tn, router_advert(&router, sllao_b, 8));
	TEST_ASSERT(memcmp(n->lladdr, sllao_b + 2, 6) == 0, "router at its new address");
	TEST_ASSERT_EQ(n->state, ND6_STALE, "to be confirmed");

	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
}

/* A router stays listed while it advertises, so when unicast probes go
   unanswered its entry is not freed but resolved again by multicast, in
   case it answers at another address. */
static void test_icmp6_router_reresolved(void)
{
	static const u8_t sllao[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xa };
	ip_addr_t router, far, ll;
	struct nd6_neighbor_cache_entry *n;
	const u8_t *hw;
	s8_t idx;
	int i;

	/* solicitations for a link-local target need a link-local source */
	test_ipaddr(&ll, "fe80::5");
	netif_add_ip6_address(&tn.netif, ip_2_ip6(&ll), &idx);
	test_ipaddr(&router, "fe80::1");
	test_ipaddr(&far, "2001:db8::1");
	test_ip_input(&tn, router_advert(&router, sllao, 8));
	n = neighbor(&router);
	TEST_ASSERT(n != NULL && n->state == ND6_STALE, "router known from its advertisement");

	hw = next_hop(&far);
	TEST_ASSERT(hw != NULL && memcmp(hw, sllao + 2, 6) == 0, "off-link: through the router");
	TEST_ASSERT_EQ(n->state, ND6_DELAY, "router to be confirmed");
	for (i = 0; i < 100 && n->state != ND6_PROBE; i++)
		nd6_tmr();
	for (i = 0; i < DPIP_ND6_MAX_MULTICAST_SOLICIT; i++)
		nd6_tmr();
	TEST_ASSERT_EQ(solicited_multicast(&router), 0, "probed at its cached address");
	nd6_tmr();
	nd6_tmr();
	TEST_ASSERT_EQ(n->state, ND6_INCOMPLETE, "no answer: resolved again");
	TEST_ASSERT_EQ(solicited_multicast(&router), 1, "by multicast");

	nd6_cleanup_netif(&tn.netif);
	netif_ip6_addr_set_state(&tn.netif, idx, IP6_ADDR_INVALID);
	test_netif_drop_tx(&tn);
}

/* When a default router stops answering, the destinations going through it
   take another one (RFC 4861 7.3.3) instead of waiting, queued, for its
   lifetime to run out. */
static void test_icmp6_router_failover(void)
{
	static const u8_t sllao_a[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xa };
	static const u8_t sllao_b[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xb };
	unsigned before = harness_mbufs_in_use();
	ip_addr_t r1, r2, far, ll;
	struct nd6_neighbor_cache_entry *n;
	const u8_t *hw;
	s8_t idx;
	int i;

	test_ipaddr(&ll, "fe80::5");
	netif_add_ip6_address(&tn.netif, ip_2_ip6(&ll), &idx);
	test_ipaddr(&r1, "fe80::1");
	test_ipaddr(&r2, "fe80::2");
	test_ipaddr(&far, "2001:db8::1");
	test_ip_input(&tn, router_advert(&r1, sllao_a, 8));
	test_ip_input(&tn, router_advert(&r2, sllao_b, 8));
	hw = next_hop(&far);
	TEST_ASSERT(hw != NULL && memcmp(hw, sllao_a + 2, 6) == 0, "through the first router");

	/* in use, and no probe of it is answered */
	n = neighbor(&r1);
	for (i = 0; i < 100 && n->state != ND6_INCOMPLETE; i++) {
		nd6_tmr();
		next_hop(&far);
	}
	TEST_ASSERT_EQ(n->state, ND6_INCOMPLETE, "the first router is gone");
	hw = next_hop(&far);
	TEST_ASSERT(hw != NULL && memcmp(hw, sllao_b + 2, 6) == 0, "through the second");

	nd6_cleanup_netif(&tn.netif);
	netif_ip6_addr_set_state(&tn.netif, idx, IP6_ADDR_INVALID);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* RFC 4861 6.3.4: an advertised MTU is copied, so a larger one raises
   it again, but never above the link's own; it reaches a destination
   already cached, where a Packet Too Big below it still applies. */
static void test_icmp6_router_mtu(void)
{
	struct mtu_option opt = { .type = ND6_OPTION_TYPE_MTU, .length = 1 };
	ip_addr_t router;
	struct rte_mbuf *m;

	test_ipaddr(&router, "fe80::1");
	next_hop(&peer6);
	opt.mtu = rte_cpu_to_be_32(1280);
	test_ip_input(&tn, router_advert(&router, &opt, 8));
	TEST_ASSERT_EQ(netif_mtu6(&tn.netif), 1280, "lowered");
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&peer6), &tn.netif), 1280,
		       "for a destination cached before");
	opt.mtu = rte_cpu_to_be_32(1400);
	test_ip_input(&tn, router_advert(&router, &opt, 8));
	TEST_ASSERT_EQ(netif_mtu6(&tn.netif), 1400, "raised");
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&peer6), &tn.netif), 1400,
		       "for the destination too");

	m = test_udp_packet(&tn.ip6, 9, &peer6, 9, "x", 1);
	test_ip_input(&tn, error_about_field(&peer6, &tn.ip6, m, ICMP6_TYPE_PTB, 0, 1350));
	rte_pktmbuf_free(m);
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&peer6), &tn.netif), 1350, "a PTB lowers the path's");
	opt.mtu = rte_cpu_to_be_32(1300);
	test_ip_input(&tn, router_advert(&router, &opt, 8));
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&peer6), &tn.netif), 1300, "the link's below it");
	opt.mtu = rte_cpu_to_be_32(9000);
	test_ip_input(&tn, router_advert(&router, &opt, 8));
	TEST_ASSERT_EQ(netif_mtu6(&tn.netif), tn.netif.mtu, "bounded by the link's");
	TEST_ASSERT_EQ(nd6_get_destination_mtu(ip_2_ip6(&peer6), &tn.netif), 1350, "the PTB's above it");

	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
}

/* RFC 4861 4.6: an option of a type not handled is skipped whatever its
   length, also in an advertisement that arrives as a chain. */
static void test_icmp6_router_long_option(void)
{
	u8_t opts[48] = { 31, 5 };	/* a 40-byte DNSSL (RFC 8106) */
	struct mtu_option *mtu = (struct mtu_option *)(opts + 40);
	ip_addr_t router;
	struct rte_mbuf *p;

	mtu->type = ND6_OPTION_TYPE_MTU;
	mtu->length = 1;
	mtu->mtu = rte_cpu_to_be_32(1400);
	test_ipaddr(&router, "fe80::1");
	p = router_advert(&router, opts, sizeof(opts));
	/* the MTU option straddles the two segments */
	rte_pktmbuf_trim(p, 4);
	rte_pktmbuf_chain(p, test_mbuf_chain(opts + 44, 4));
	test_ip_input(&tn, p);
	TEST_ASSERT_EQ(netif_mtu6(&tn.netif), 1400, "the option after it applies");

	tn.netif.mtu6 = tn.netif.mtu;
	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
}

/* RFC 4861 6.3.4: a Router Lifetime of zero lists no default router,
   though the advertisement's options still apply. */
static void test_icmp6_router_lifetime_zero(void)
{
	u8_t opts[16] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xa };
	struct mtu_option *mtu = (struct mtu_option *)(opts + 8);
	ip_addr_t router, far;

	mtu->type = ND6_OPTION_TYPE_MTU;
	mtu->length = 1;
	mtu->mtu = rte_cpu_to_be_32(1400);
	test_ipaddr(&router, "fe80::9");
	test_ipaddr(&far, "2001:db8::1");
	test_ip_input(&tn, router_advert_lifetime(&router, 0, opts, sizeof(opts)));
	TEST_ASSERT(next_hop(&far) == NULL, "off-link: no router");
	TEST_ASSERT_EQ(netif_mtu6(&tn.netif), 1400, "the MTU option applies");

	tn.netif.mtu6 = tn.netif.mtu;
	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
}

/* An ND message (ICMPv6 header first, checksum zero) from src to dst. */
static struct rte_mbuf *nd_message(const ip_addr_t *src, const ip_addr_t *dst,
				   const void *msg, u16_t len)
{
	u8_t *h;
	struct rte_mbuf *p = test_ip_packet(src, dst, IP6_NEXTH_ICMP6, len, (void **)&h);

	test_ip_set_ttl(p, 255);
	memcpy(h, msg, len);
	*(u16_t *)(h + 2) = test_transport_cksum(p, IP6_NEXTH_ICMP6, len, src, dst);
	return p;
}

/* An autonomous on-link prefix forms an address, tentative, from the
   link-local one's interface ID (RFC 4862 5.5.3), unless an option of
   length zero, even after the prefix, drops the whole advertisement
   (RFC 4861 6.1.2); an advertisement for it from another node makes it a
   duplicate (RFC 4862 5.4.4), one for an address in use changes nothing. */
static void test_icmp6_slaac(void)
{
	/* a prefix, an MTU, then a zero-length option */
	u8_t opts[sizeof(struct prefix_option) + sizeof(struct mtu_option) + 8] = { 0 };
	struct prefix_option *pi = (struct prefix_option *)opts;
	struct mtu_option *mtu = (struct mtu_option *)(pi + 1);
	struct na_header na = { .type = ICMP6_TYPE_NA, .flags = ND6_FLAG_OVERRIDE };
	ip_addr_t ll, router, prefix, slaac, onlink, allnodes;
	unsigned before = harness_mbufs_in_use();
	u16_t mtu6 = netif_mtu6(&tn.netif);
	s8_t ours = netif_get_ip6_addr_match(&tn.netif, ip_2_ip6(&tn.ip6)), ll_idx, idx;
	u32_t tx;

	test_ipaddr(&ll, "fe80::5");
	test_ipaddr(&router, "fe80::1");
	test_ipaddr(&prefix, "fc00:7::");
	test_ipaddr(&slaac, "fc00:7::5");
	test_ipaddr(&onlink, "fc00:7::9");
	test_ipaddr(&allnodes, "ff02::1");
	netif_add_ip6_address(&tn.netif, ip_2_ip6(&ll), &ll_idx);
	pi->type = ND6_OPTION_TYPE_PREFIX_INFO;
	pi->length = sizeof(*pi) / 8;
	pi->prefix_length = 64;
	pi->flags = ND6_PREFIX_FLAG_ON_LINK | ND6_PREFIX_FLAG_AUTONOMOUS;
	pi->valid_lifetime = rte_cpu_to_be_32(3600);
	pi->preferred_lifetime = rte_cpu_to_be_32(1800);
	memcpy(&pi->prefix, ip_2_ip6(&prefix)->addr, 16);
	mtu->type = ND6_OPTION_TYPE_MTU;
	mtu->length = 1;
	mtu->mtu = rte_cpu_to_be_32(1400);
	opts[sizeof(opts) - 8] = 31;

	tx = tn.tx_calls;
	test_ip_input(&tn, router_advert(&router, opts, sizeof(opts)));
	TEST_ASSERT_EQ(netif_get_ip6_addr_match(&tn.netif, ip_2_ip6(&slaac)), -1,
		       "zero-length option: no address");
	TEST_ASSERT_EQ(netif_mtu6(&tn.netif), mtu6, "nor MTU");
	TEST_ASSERT(neighbor(&router) == NULL, "nor router");
	TEST_ASSERT_EQ(tn.tx_calls, tx, "nothing sent");

	test_ip_input(&tn, router_advert(&router, opts, sizeof(opts) - 8));
	idx = netif_get_ip6_addr_match(&tn.netif, ip_2_ip6(&slaac));
	TEST_ASSERT(idx > 0, "address formed");
	TEST_ASSERT_EQ(netif_ip6_addr_state(&tn.netif, idx), IP6_ADDR_TENTATIVE, "tentative");
	TEST_ASSERT_EQ(netif_mtu6(&tn.netif), 1400, "MTU lowered");
	next_hop(&onlink);
	TEST_ASSERT(neighbor(&onlink) != NULL, "the prefix is on-link: no router in between");

	memcpy(&na.target_address, ip_2_ip6(&tn.ip6)->addr, 16);
	test_ip_input(&tn, nd_message(&peer6, &allnodes, &na, sizeof(na)));
	TEST_ASSERT_EQ(netif_ip6_addr_state(&tn.netif, ours), IP6_ADDR_PREFERRED, "an address in use stays");
	memcpy(&na.target_address, ip_2_ip6(&slaac)->addr, 16);
	test_ip_input(&tn, nd_message(&peer6, &allnodes, &na, sizeof(na)));
	TEST_ASSERT_EQ(netif_ip6_addr_state(&tn.netif, idx), IP6_ADDR_DUPLICATED, "a tentative one is a duplicate");

	netif_ip6_addr_set_state(&tn.netif, idx, IP6_ADDR_INVALID);
	netif_ip6_addr_set_state(&tn.netif, ll_idx, IP6_ADDR_INVALID);
	tn.netif.mtu6 = tn.netif.mtu;
	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* Bytes [off, off + len) of what p carries, behind a Fragment header in a
   packet of its own with p's addresses and hop limit; p is left alone. */
static struct rte_mbuf *fragment_of(const struct rte_mbuf *p, u16_t off, u16_t len, int more)
{
	const struct rte_ipv6_hdr *iph = rte_pktmbuf_mtod(p, const struct rte_ipv6_hdr *);
	struct rte_ipv6_fragment_ext *fh;
	struct rte_mbuf *f = test_ip_packet(&peer6, &tn.ip6, IP6_NEXTH_FRAGMENT,
					    sizeof(*fh) + len, (void **)&fh);
	struct rte_ipv6_hdr *fiph = rte_pktmbuf_mtod(f, struct rte_ipv6_hdr *);

	fiph->src_addr = iph->src_addr;
	fiph->dst_addr = iph->dst_addr;
	fiph->hop_limits = iph->hop_limits;
	fh->next_header = iph->proto;
	fh->reserved = 0;
	fh->frag_data = rte_cpu_to_be_16(off | (more ? 1 : 0));
	fh->id = rte_cpu_to_be_32(0x6980);
	memcpy(fh + 1, (const u8_t *)(iph + 1) + off, len);
	return f;
}

/* RFC 6980 5: a neighbour discovery message that comes with a Fragment
   header is ignored, alone behind it or reassembled: fragmented, an
   advertisement gets past the RA-Guard of a switch. */
static void test_icmp6_nd_fragmented_ignored(void)
{
	/* a source link-layer address, then an on-link prefix */
	u8_t opts[8 + sizeof(struct prefix_option)] =
	    { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xa };
	struct prefix_option *pi = (struct prefix_option *)(opts + 8);
	u16_t len = sizeof(struct ra_header) + sizeof(opts);
	unsigned before = harness_mbufs_in_use();
	uint64_t drop = dpip_stats.icmp6.drop;
	ip_addr_t router, onlink;
	struct rte_mbuf *ra, *m;

	test_ipaddr(&router, "fe80::1");
	test_ipaddr(&onlink, "fc00:9::5");
	pi->type = ND6_OPTION_TYPE_PREFIX_INFO;
	pi->length = sizeof(*pi) / 8;
	pi->prefix_length = 64;
	pi->flags = ND6_PREFIX_FLAG_ON_LINK;
	pi->valid_lifetime = rte_cpu_to_be_32(3600);
	memcpy(&pi->prefix, ip_2_ip6(&onlink)->addr, 8);
	ra = router_advert(&router, opts, sizeof(opts));

	test_ip_input(&tn, fragment_of(ra, 0, len, 0));
	TEST_ASSERT(neighbor(&router) == NULL, "behind a Fragment header: no router");
	next_hop(&onlink);
	TEST_ASSERT(neighbor(&onlink) == NULL, "nor prefix");
	TEST_ASSERT_EQ(dpip_stats.icmp6.drop, drop + 1, "dropped");

	test_ip_input(&tn, fragment_of(ra, 0, 24, 1));
	test_ip_input(&tn, fragment_of(ra, 24, len - 24, 0));
	TEST_ASSERT(neighbor(&router) == NULL, "in two fragments: no router");
	next_hop(&onlink);
	TEST_ASSERT(neighbor(&onlink) == NULL, "nor prefix");
	TEST_ASSERT_EQ(dpip_stats.icmp6.drop, drop + 2, "dropped once reassembled");

	m = solicitation(&peer6, &tn.ip6, opts, 8);
	test_ip_input(&tn, fragment_of(m, 0, sizeof(struct ns_header) + 8, 0));
	rte_pktmbuf_free(m);
	TEST_ASSERT(test_netif_pop_tx(&tn) == NULL, "a solicitation: not answered");

	/* the Fragment header is what was wrong with them, and only for
	   neighbour discovery */
	m = echo_request(&peer6, &tn.ip6, 8);
	test_ip_input(&tn, fragment_of(m, 0, 16, 0));
	rte_pktmbuf_free(m);
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL, "an echo request behind one is answered");
	rte_pktmbuf_free(m);
	test_ip_input(&tn, ra);
	TEST_ASSERT(neighbor(&router) != NULL, "the advertisement itself lists the router");
	next_hop(&onlink);
	TEST_ASSERT(neighbor(&onlink) != NULL, "and the prefix");

	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* Only a destination's first hop may redirect it (RFC 4861 8.1). */
static void test_icmp6_redirect(void)
{
	static const u8_t sllao[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xa };
	struct {
		struct redirect_header h;
		u8_t tllao[8];
	} rd = { .h.type = ICMP6_TYPE_RD,
		 .tllao = { ND6_OPTION_TYPE_TARGET_LLADDR, 1, 2, 0, 0, 0, 0, 0xb } };
	ip_addr_t router, other, target, far;
	unsigned before = harness_mbufs_in_use();
	const u8_t *hw;

	test_ipaddr(&router, "fe80::1");
	test_ipaddr(&other, "fe80::9");
	test_ipaddr(&target, "fe80::2");
	test_ipaddr(&far, "2001:db8::1");
	memcpy(&rd.h.target_address, ip_2_ip6(&target)->addr, 16);
	memcpy(&rd.h.destination_address, ip_2_ip6(&far)->addr, 16);
	test_ip_input(&tn, router_advert(&router, sllao, sizeof(sllao)));
	hw = next_hop(&far);
	TEST_ASSERT(hw != NULL && memcmp(hw, sllao + 2, 6) == 0, "through the router");

	test_ip_input(&tn, nd_message(&other, &tn.ip6, &rd, sizeof(rd)));
	hw = next_hop(&far);
	TEST_ASSERT(hw != NULL && memcmp(hw, sllao + 2, 6) == 0, "another router's redirect ignored");
	TEST_ASSERT(neighbor(&target) == NULL, "nor its target cached");
	test_ip_input(&tn, nd_message(&router, &tn.ip6, &rd, sizeof(rd)));
	hw = next_hop(&far);
	TEST_ASSERT(hw != NULL && memcmp(hw, rd.tllao + 2, 6) == 0, "the first hop's redirect followed");

	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* A router takes no Redirect (RFC 4861 8.2).  A Redirect's Target
   link-layer address that differs from the one cached replaces it, and
   the neighbor is to be confirmed again (8.3). */
static void test_icmp6_redirect_router_and_moved_target(void)
{
	static const u8_t sllao[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xa };
	struct {
		struct redirect_header h;
		u8_t tllao[8];
	} rd = { .h.type = ICMP6_TYPE_RD,
		 .tllao = { ND6_OPTION_TYPE_TARGET_LLADDR, 1, 2, 0, 0, 0, 0, 0xb } };
	ip_addr_t router, target, far, far2;
	unsigned before = harness_mbufs_in_use();
	struct nd6_neighbor_cache_entry *nc;
	const u8_t *hw;

	test_ipaddr(&router, "fe80::1");
	test_ipaddr(&target, "fe80::2");
	test_ipaddr(&far, "2001:db8::1");
	test_ipaddr(&far2, "2001:db8::2");
	memcpy(&rd.h.target_address, ip_2_ip6(&target)->addr, 16);
	memcpy(&rd.h.destination_address, ip_2_ip6(&far)->addr, 16);
	test_ip_input(&tn, router_advert(&router, sllao, sizeof(sllao)));
	hw = next_hop(&far);
	TEST_ASSERT(hw != NULL && memcmp(hw, sllao + 2, 6) == 0, "through the router");

	ip_set_forwarding(1);
	test_ip_input(&tn, nd_message(&router, &tn.ip6, &rd, sizeof(rd)));
	ip_set_forwarding(0);
	hw = next_hop(&far);
	TEST_ASSERT(hw != NULL && memcmp(hw, sllao + 2, 6) == 0, "a router takes no Redirect");
	TEST_ASSERT(neighbor(&target) == NULL, "nor caches its target");

	test_ip_input(&tn, nd_message(&router, &tn.ip6, &rd, sizeof(rd)));
	nc = neighbor(&target);
	TEST_ASSERT(nc != NULL && memcmp(nc->lladdr, rd.tllao + 2, 6) == 0, "a host does");
	if (nc == NULL)
		return;
	nc->state = ND6_REACHABLE;
	nc->counter.reachable_time = 30000;

	hw = next_hop(&far2);
	TEST_ASSERT(hw != NULL && memcmp(hw, sllao + 2, 6) == 0, "another destination, through the router");
	memcpy(&rd.h.destination_address, ip_2_ip6(&far2)->addr, 16);
	rd.tllao[7] = 0xc;
	test_ip_input(&tn, nd_message(&router, &tn.ip6, &rd, sizeof(rd)));
	TEST_ASSERT(memcmp(nc->lladdr, rd.tllao + 2, 6) == 0, "the target's new address taken");
	TEST_ASSERT_EQ(nc->state, ND6_STALE, "to be confirmed");
	rd.tllao[7] = 0xb;
	nc->state = ND6_REACHABLE;
	memcpy(nc->lladdr, rd.tllao + 2, 6);
	test_ip_input(&tn, nd_message(&router, &tn.ip6, &rd, sizeof(rd)));
	TEST_ASSERT_EQ(nc->state, ND6_REACHABLE, "the same address changes nothing");

	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

static u8_t neighbor_state(const ip_addr_t *addr)
{
	struct nd6_neighbor_cache_entry *n = neighbor(addr);

	return n != NULL ? n->state : ND6_NO_ENTRY;
}

/* A full neighbor cache recycles a stale entry before a delayed or a
   reachable one. */
static void test_icmp6_neighbor_cache_full(void)
{
	static const u8_t sllao[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xa };
	unsigned before = harness_mbufs_in_use();
	ip_addr_t src[DPIP_ND6_NUM_NEIGHBORS + 1];
	char s[32];
	int i;

	nd6_cleanup_netif(&tn.netif);
	for (i = 0; i <= DPIP_ND6_NUM_NEIGHBORS; i++) {
		snprintf(s, sizeof(s), "fc00:5::%x", 0x200 + i);
		test_ipaddr(&src[i], s);
	}
	/* a solicitation leaves its source delayed; src[0] is made stale */
	test_ip_input(&tn, solicitation(&src[0], &tn.ip6, sllao, sizeof(sllao)));
	next_hop(&src[0]);
	nd6_reachability_hint(ip_2_ip6(&src[0]));
	for (i = 0; i < 100 && neighbor_state(&src[0]) == ND6_REACHABLE; i++)
		nd6_tmr();
	TEST_ASSERT_EQ(neighbor_state(&src[0]), ND6_STALE, "stale");
	for (i = 1; i < DPIP_ND6_NUM_NEIGHBORS; i++)
		test_ip_input(&tn, solicitation(&src[i], &tn.ip6, sllao, sizeof(sllao)));
	next_hop(&src[1]);
	nd6_reachability_hint(ip_2_ip6(&src[1]));
	TEST_ASSERT_EQ(neighbor_state(&src[1]), ND6_REACHABLE, "reachable");
	TEST_ASSERT_EQ(neighbor_state(&src[2]), ND6_DELAY, "delayed");

	test_ip_input(&tn, solicitation(&src[DPIP_ND6_NUM_NEIGHBORS], &tn.ip6,
					sllao, sizeof(sllao)));
	TEST_ASSERT_EQ(neighbor_state(&src[DPIP_ND6_NUM_NEIGHBORS]), ND6_DELAY,
		       "the newcomer has an entry");
	TEST_ASSERT_EQ(neighbor_state(&src[0]), ND6_NO_ENTRY, "the stale one went");
	for (i = 1; i < DPIP_ND6_NUM_NEIGHBORS; i++)
		TEST_ASSERT(neighbor_state(&src[i]) != ND6_NO_ENTRY, "the others stay");

	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* RFC 6583: once half of a full neighbor cache is being resolved, a new
   entry takes one of those, so a scan of the prefix cannot push out every
   neighbor that is known. */
static void test_icmp6_neighbor_cache_scan(void)
{
	static const u8_t sllao[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xa };
	unsigned before = harness_mbufs_in_use();
	ip_addr_t known[DPIP_ND6_NUM_NEIGHBORS], scanned;
	int i, left = 0, resolving = 0;
	char s[32];

	nd6_cleanup_netif(&tn.netif);
	for (i = 0; i < DPIP_ND6_NUM_NEIGHBORS; i++) {
		snprintf(s, sizeof(s), "fc00:5::%x", 0x200 + i);
		test_ipaddr(&known[i], s);
		test_ip_input(&tn, solicitation(&known[i], &tn.ip6, sllao, sizeof(sllao)));
	}
	for (i = 0; i < 4 * DPIP_ND6_NUM_NEIGHBORS; i++) {
		snprintf(s, sizeof(s), "fc00:5::%x", 0x1000 + i);
		test_ipaddr(&scanned, s);
		TEST_ASSERT(next_hop(&scanned) == NULL, "nobody answers there");
	}
	for (i = 0; i < DPIP_ND6_NUM_NEIGHBORS; i++) {
		left += neighbor_state(&known[i]) != ND6_NO_ENTRY;
		resolving += neighbor_cache[i].state == ND6_INCOMPLETE;
	}
	TEST_ASSERT_EQ(left, DPIP_ND6_NUM_NEIGHBORS / 2, "half the cache stays with the neighbors known");
	TEST_ASSERT_EQ(resolving, DPIP_ND6_NUM_NEIGHBORS / 2, "the other half is being resolved");
	TEST_ASSERT_EQ(neighbor_state(&scanned), ND6_INCOMPLETE, "the last address asked for among them");

	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* RFC 4861 7.2.5: what an advertisement does to its target's entry goes by
   the entry's state, the Solicited and Override flags and the address
   given, not by where it was sent. */
static void test_icmp6_neighbor_advertisement(void)
{
	static const u8_t sllao[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xa };
	const u8_t S = ND6_FLAG_SOLICITED, O = ND6_FLAG_OVERRIDE;
	unsigned before = harness_mbufs_in_use();
	struct nd6_neighbor_cache_entry *n;
	ip_addr_t peer, allnodes;
	struct rte_mbuf *m;
	int i;

	test_ipaddr(&peer, "fc00:5::9");
	test_ipaddr(&allnodes, "ff02::1");
	test_ip_input(&tn, solicitation(&peer, &tn.ip6, sllao, sizeof(sllao)));
	n = neighbor(&peer);
	TEST_ASSERT(n != NULL, "the solicitor has an entry");
	for (i = 0; i < 100 && n->state != ND6_PROBE; i++)
		nd6_tmr();
	TEST_ASSERT_EQ(n->state, ND6_PROBE, "probed");
	test_netif_drop_tx(&tn);

	/* the answer to a unicast probe need not repeat the address (7.2.4) */
	test_ip_input(&tn, neighbor_advert(&peer, &tn.ip6, S | O, 0));
	TEST_ASSERT_EQ(n->state, ND6_REACHABLE, "solicited, override, no option: confirmed");
	TEST_ASSERT_EQ(n->lladdr[5], 0xa, "at the address known");

	test_ip_input(&tn, neighbor_advert(&peer, &tn.ip6, S, 0xb));
	TEST_ASSERT_EQ(n->state, ND6_STALE, "another address without override: doubt");
	TEST_ASSERT_EQ(n->lladdr[5], 0xa, "but the address stays");
	test_ip_input(&tn, neighbor_advert(&peer, &tn.ip6, S, 0xb));
	TEST_ASSERT(n->state == ND6_STALE && n->lladdr[5] == 0xa, "and no more than doubt");
	test_ip_input(&tn, neighbor_advert(&peer, &tn.ip6, O, 0xa));
	TEST_ASSERT_EQ(n->state, ND6_STALE, "not solicited, nothing new: no confirmation");
	test_ip_input(&tn, neighbor_advert(&peer, &tn.ip6, S, 0xa));
	TEST_ASSERT_EQ(n->state, ND6_REACHABLE, "solicited, the same address: confirmed");

	test_ip_input(&tn, neighbor_advert(&peer, &allnodes, O, 0xa));
	TEST_ASSERT_EQ(n->state, ND6_REACHABLE, "unsolicited, nothing new: nothing changes");
	test_ip_input(&tn, neighbor_advert(&peer, &allnodes, O, 0xb));
	TEST_ASSERT_EQ(n->state, ND6_STALE, "unsolicited, override, a new address: to be confirmed");
	TEST_ASSERT_EQ(n->lladdr[5], 0xb, "at the new address");
	nd6_cleanup_netif(&tn.netif);

	/* while the address is being resolved only one that gives it counts,
	   Override or not, and what waited is sent */
	next_hop(&peer);
	n = neighbor(&peer);
	TEST_ASSERT(n != NULL && n->state == ND6_INCOMPLETE && n->q != NULL, "resolving, a packet waits");
	test_netif_drop_tx(&tn);
	test_ip_input(&tn, neighbor_advert(&peer, &tn.ip6, S | O, 0));
	TEST_ASSERT_EQ(n->state, ND6_INCOMPLETE, "no address given: still resolving");
	test_ip_input(&tn, neighbor_advert(&peer, &allnodes, 0, 0xc));
	TEST_ASSERT_EQ(n->state, ND6_STALE, "unsolicited: resolved, to be confirmed");
	TEST_ASSERT_EQ(n->lladdr[5], 0xc, "at the address given");
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL && n->q == NULL, "the packet that waited is sent");
	rte_pktmbuf_free(m);

	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* The Reachable Time a router advertises is how long a confirmation holds,
   on every netif of the instance.  More than the hour a router may
   advertise (RFC 4861 6.2.1) is ignored: 0xffffffff ms would end
   unreachability detection for 49 days. */
static void test_icmp6_reachable_time_bounded(void)
{
	static const u8_t sllao[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xa };
	static const u32_t ms[] = { 5000, DPIP_ND6_REACHABLE_TIME, 3600001, 0xffffffff };
	struct ra_header ra = { .type = ICMP6_TYPE_RA };	/* lifetime 0: no default router */
	struct nd6_neighbor_cache_entry *n;
	ip_addr_t router, peer;
	unsigned k;
	int i;

	test_ipaddr(&router, "fe80::1");
	test_ipaddr(&peer, "fc00:5::9");
	test_ip_input(&tn, solicitation(&peer, &tn.ip6, sllao, sizeof(sllao)));
	n = neighbor(&peer);
	TEST_ASSERT(n != NULL, "the solicitor has an entry");

	for (k = 0; k < RTE_DIM(ms); k++) {
		ra.reachable_time = rte_cpu_to_be_32(ms[k]);
		test_ip_input(&tn, test_nd_packet(&router, &tn.ip6, &ra, sizeof(ra)));
		test_ip_input(&tn, neighbor_advert(&peer, &tn.ip6, ND6_FLAG_SOLICITED, 0xa));
		TEST_ASSERT_EQ(n->state, ND6_REACHABLE, "confirmed");
		for (i = 0; i < 100 && n->state == ND6_REACHABLE; i++)
			nd6_tmr();
		if (k == 0)
			TEST_ASSERT_EQ(i, 5, "reachable for the five seconds advertised");
		else
			TEST_ASSERT_EQ(i, DPIP_ND6_REACHABLE_TIME / ND6_TMR_INTERVAL,
				       "the default again, whatever above an hour came after");
	}
	/* what a router said is the instance's: the next one (dpip_init)
	   starts from the default */
	ra.reachable_time = rte_cpu_to_be_32(5000);
	test_ip_input(&tn, test_nd_packet(&router, &tn.ip6, &ra, sizeof(ra)));
	nd6_init();
	test_ip_input(&tn, neighbor_advert(&peer, &tn.ip6, ND6_FLAG_SOLICITED, 0xa));
	for (i = 0; i < 100 && n->state == ND6_REACHABLE; i++)
		nd6_tmr();
	TEST_ASSERT_EQ(i, DPIP_ND6_REACHABLE_TIME / ND6_TMR_INTERVAL, "the default in a new instance");
	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
}

/* RFC 4861 7.2.5: a default router whose advertisement comes without the
   Router flag has become a host: off the list, and its destinations go
   through another router. */
static void test_icmp6_router_becomes_host(void)
{
	static const u8_t sllao_a[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xa };
	static const u8_t sllao_b[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xb };
	const u8_t R = ND6_FLAG_ROUTER, O = ND6_FLAG_OVERRIDE;
	unsigned before = harness_mbufs_in_use();
	ip_addr_t r1, r2, far, allnodes;
	const u8_t *hw;

	test_ipaddr(&r1, "fe80::1");
	test_ipaddr(&r2, "fe80::2");
	test_ipaddr(&far, "2001:db8::1");
	test_ipaddr(&allnodes, "ff02::1");
	test_ip_input(&tn, router_advert(&r1, sllao_a, 8));
	test_ip_input(&tn, router_advert(&r2, sllao_b, 8));
	test_ip_input(&tn, neighbor_advert(&r1, &allnodes, R | O, 0xa));
	hw = next_hop(&far);
	TEST_ASSERT(hw != NULL && hw[5] == 0xa, "through the first router while it says it is one");

	test_ip_input(&tn, neighbor_advert(&r1, &allnodes, O, 0xa));
	TEST_ASSERT(neighbor(&r1) != NULL && !neighbor(&r1)->isrouter, "a host now");
	hw = next_hop(&far);
	TEST_ASSERT(hw != NULL && hw[5] == 0xb, "through the second router");
	test_ip_input(&tn, neighbor_advert(&r2, &allnodes, O, 0xb));
	TEST_ASSERT(next_hop(&far) == NULL, "which went too: no route");

	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* The neighbor cache full of link-local sources of echo requests: half of
   them reachable, the others being resolved (fewer than would make a new
   entry take one of them), two replies waiting for 'first'.  Output goes
   through neighbor discovery until the caller restores output_ip6. */
static void fill_neighbor_cache(const ip_addr_t *first)
{
	ip_addr_t src;
	char s[32];
	int i;

	nd6_cleanup_netif(&tn.netif);
	tn.netif.output_ip6 = ethip6_output;
	test_ip_input(&tn, echo_request(first, &tn.ip6, 8));
	test_ip_input(&tn, echo_request(first, &tn.ip6, 8));
	for (i = 1; i < DPIP_ND6_NUM_NEIGHBORS; i++) {
		snprintf(s, sizeof(s), "fe80::%x", 0x100 + i);
		test_ipaddr(&src, s);
		test_ip_input(&tn, echo_request(&src, &tn.ip6, 8));
		if (i >= DPIP_ND6_NUM_NEIGHBORS / 2)
			test_ip_input(&tn, neighbor_advert(&src, &tn.ip6, ND6_FLAG_SOLICITED |
							   ND6_FLAG_OVERRIDE, 0xe));
	}
	test_netif_drop_tx(&tn);
}

/* A Redirect from a neighbour that makes target its own next hop. */
static struct rte_mbuf *redirect_self(const ip_addr_t *nbr, const ip_addr_t *target)
{
	struct redirect_header rd = { .type = ICMP6_TYPE_RD };

	memcpy(&rd.target_address, ip_2_ip6(target)->addr, 16);
	memcpy(&rd.destination_address, ip_2_ip6(nbr)->addr, 16);
	return nd_message(nbr, &tn.ip6, &rd, sizeof(rd));
}

/* Drops what was sent: 1 if a UDP datagram left in a frame for the MAC
   ending in mac (output through neighbor discovery). */
static int udp_sent_to(u8_t mac)
{
	struct rte_mbuf *m;
	int sent = 0;

	while ((m = test_netif_pop_tx(&tn)) != NULL) {
		struct rte_ether_hdr *eth = rte_pktmbuf_mtod(m, struct rte_ether_hdr *);

		if (eth->ether_type == RTE_BE16(RTE_ETHER_TYPE_IPV6) &&
		    eth->dst_addr.addr_bytes[5] == mac &&
		    ((struct rte_ipv6_hdr *)(eth + 1))->proto == IP6_NEXTH_UDP)
			sent = 1;
		rte_pktmbuf_free(m);
	}
	return sent;
}

/* What waits for a neighbour's address is sent as soon as a message gives
   it: its solicitation, a router's advertisement, a Redirect naming it.
   None of them shows the neighbour can be reached (RFC 4861 7.3.3). */
static void test_icmp6_queue_sent_when_resolved(void)
{
	static const u8_t sllao[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xa };
	struct {
		struct redirect_header h;
		u8_t tllao[8];
	} rd = { .h.type = ICMP6_TYPE_RD,
		 .tllao = { ND6_OPTION_TYPE_TARGET_LLADDR, 1, 2, 0, 0, 0, 0, 0xb } };
	netif_output_ip6_fn output_ip6 = tn.netif.output_ip6;
	unsigned before = harness_mbufs_in_use();
	ip_addr_t peer, router, other, far;
	struct nd6_neighbor_cache_entry *n;

	test_ipaddr(&peer, "fc00:5::9");
	test_ipaddr(&router, "fe80::1");
	test_ipaddr(&other, "fe80::2");
	test_ipaddr(&far, "2001:db8::1");
	ip6_addr_assign_zone(ip_2_ip6(&other), IP6_UNICAST, &tn.netif);
	tn.netif.output_ip6 = ethip6_output;

	next_hop(&peer);
	n = neighbor(&peer);
	TEST_ASSERT(n != NULL && n->q != NULL, "resolving a neighbour, a datagram waits");
	test_netif_drop_tx(&tn);
	test_ip_input(&tn, solicitation(&peer, &tn.ip6, sllao, sizeof(sllao)));
	TEST_ASSERT(udp_sent_to(0xa), "sent on its solicitation");
	TEST_ASSERT(n->q == NULL, "nothing left waiting");

	/* a router that advertises without its address, then with */
	test_ip_input(&tn, router_advert(&router, "", 0));
	n = neighbor(&router);
	TEST_ASSERT(n != NULL && n->state == ND6_INCOMPLETE, "resolving the router");
	next_hop(&far);
	TEST_ASSERT(n->q != NULL, "a datagram for it to forward waits");
	test_netif_drop_tx(&tn);
	test_ip_input(&tn, router_advert(&router, sllao, sizeof(sllao)));
	TEST_ASSERT(udp_sent_to(0xa), "sent on its advertisement");
	TEST_ASSERT_EQ(n->state, ND6_DELAY, "to a router yet to be confirmed");

	/* the router redirects far to a neighbour being resolved */
	next_hop(&other);
	n = neighbor(&other);
	TEST_ASSERT(n != NULL && n->q != NULL, "resolving another neighbour");
	test_netif_drop_tx(&tn);
	memcpy(&rd.h.target_address, ip_2_ip6(&other)->addr, 16);
	memcpy(&rd.h.destination_address, ip_2_ip6(&far)->addr, 16);
	test_ip_input(&tn, nd_message(&router, &tn.ip6, &rd, sizeof(rd)));
	TEST_ASSERT(udp_sent_to(0xb), "sent on the Redirect that names it");
	TEST_ASSERT_EQ(n->state, ND6_DELAY, "to be confirmed too");

	tn.netif.output_ip6 = output_ip6;
	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* A packet whose next hop changed while it waited is sent when the old next
   hop's address arrives.  Resolving the new one then recycles that very
   entry, the only one in a full cache that is not being resolved, and the
   packet is queued on it again: the flush ends all the same, and whichever
   message gave the address does not take the entry for the old neighbour's
   afterwards. */
static void test_icmp6_queue_flush_recycles_entry(void)
{
	static const char *const by[] = { "advertisement", "solicitation",
		"router advertisement", "redirect", "timer" };
	static const u8_t sllao[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xd };
	struct {
		struct redirect_header h;
		u8_t tllao[8];
	} rd = { .h.type = ICMP6_TYPE_RD,
		 .tllao = { ND6_OPTION_TYPE_TARGET_LLADDR, 1, 2, 0, 0, 0, 0, 0xd } };
	netif_output_ip6_fn output_ip6 = tn.netif.output_ip6;
	unsigned before = harness_mbufs_in_use(), how;
	size_t blocks = unit_alloc_outstanding;
	struct nd6_neighbor_cache_entry *n;
	ip_addr_t nbr, target, other;

	test_ipaddr(&nbr, "fe80::d");
	test_ipaddr(&target, "fe80::7");
	test_ipaddr(&other, "fe80::101");	/* one more in the cache */
	memcpy(&rd.h.target_address, ip_2_ip6(&nbr)->addr, 16);
	memcpy(&rd.h.destination_address, ip_2_ip6(&other)->addr, 16);

	for (how = 0; how < RTE_DIM(by); how++) {
		fill_neighbor_cache(&nbr);
		test_ip_input(&tn, redirect_self(&nbr, &target));
		switch (how) {
		case 0:
			test_ip_input(&tn, neighbor_advert(&nbr, &tn.ip6, ND6_FLAG_SOLICITED |
							   ND6_FLAG_OVERRIDE, 0xd));
			break;
		case 1:
			test_ip_input(&tn, solicitation(&nbr, &tn.ip6, sllao, sizeof(sllao)));
			break;
		case 2:
			test_ip_input(&tn, router_advert_lifetime(&nbr, 0, sllao, sizeof(sllao)));
			break;
		case 3:
			/* another neighbour redirects itself to it */
			test_ip_input(&tn, nd_message(&other, &tn.ip6, &rd, sizeof(rd)));
			break;
		default:
			/* nothing leaves a reachable entry with packets waiting
			   any more; the timer would still send them */
			n = neighbor(&nbr);
			TEST_ASSERT(n != NULL && n->q != NULL, "replies waiting");
			n->state = ND6_REACHABLE;
			n->counter.reachable_time = DPIP_ND6_REACHABLE_TIME;
			nd6_tmr();
			break;
		}
		TEST_ASSERT_EQ(neighbor_state(&nbr), ND6_NO_ENTRY, by[how]);
		TEST_ASSERT_EQ(neighbor_state(&target), ND6_INCOMPLETE, by[how]);
	}

	tn.netif.output_ip6 = output_ip6;
	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
	TEST_ASSERT_EQ(unit_alloc_outstanding, blocks, "no queue entry leaked");
}

/* Pops what was sent: 1 if it is an ICMPv6 'type' from src to dst, hop
   limit 255, checksummed, about target (NULL: an RS) and, when opt is
   given, ending in that link-layer option with our address. */
static int nd_sent(u8_t type, const ip_addr_t *src, const ip_addr_t *dst,
		   const ip_addr_t *target, u8_t opt)
{
	u16_t hlen = target != NULL ? sizeof(struct ns_header) : sizeof(struct rs_header);
	unsigned len = hlen + (opt ? 8 : 0);
	struct rte_mbuf *m = test_netif_pop_tx(&tn);
	struct rte_ipv6_hdr *ip6;
	const u8_t *h;
	int ok;

	if (m == NULL)
		return 0;
	ip6 = rte_pktmbuf_mtod(m, struct rte_ipv6_hdr *);
	h = (const u8_t *)(ip6 + 1);
	ok = h[0] == type && h[1] == 0 && (h[4] | h[5] | h[6] | h[7]) == 0 &&
	     ip6->hop_limits == 255 && rte_pktmbuf_pkt_len(m) == IP6_HLEN + len &&
	     memcmp(&ip6->src_addr, ip_2_ip6(src)->addr, 16) == 0 &&
	     memcmp(&ip6->dst_addr, ip_2_ip6(dst)->addr, 16) == 0 &&
	     test_transport_cksum(m, IP6_NEXTH_ICMP6, len, src, dst) == 0 &&
	     (target == NULL || memcmp(h + 8, ip_2_ip6(target)->addr, 16) == 0) &&
	     (!opt || (h[hlen] == opt && h[hlen + 1] == 1 &&
		       memcmp(h + hlen + 2, tn.netif.hwaddr, 6) == 0));
	rte_pktmbuf_free(m);
	return ok;
}

/* Our solicitations carry our link-layer address unless sent from the
   unspecified address (RFC 4861 4.1, 4.3; RFC 4862 5.4.2). */
static void test_icmp6_solicitations_sent(void)
{
	static const u8_t sllao[8] = { ND6_OPTION_TYPE_SOURCE_LLADDR, 1, 2, 0, 0, 0, 0, 0xa };
	ip_addr_t any, tent, tent_snm, peer, peer_snm, ll, router, router_snm, allrouters;
	ip_addr_t far, far_snm;
	struct prefix_option pi;
	unsigned before = harness_mbufs_in_use();
	s8_t idx;
	int i;

	nd6_cleanup_netif(&tn.netif);
	test_netif_drop_tx(&tn);
	test_ipaddr(&any, "::");

	test_ipaddr(&tent, "fc00:5::7");
	test_ipaddr(&tent_snm, "ff02::1:ff00:7");
	netif_add_ip6_address(&tn.netif, ip_2_ip6(&tent), &idx);
	netif_ip6_addr_set_state(&tn.netif, idx, IP6_ADDR_TENTATIVE);	/* added preferred */
	nd6_tmr();
	netif_ip6_addr_set_state(&tn.netif, idx, IP6_ADDR_INVALID);
	TEST_ASSERT(nd_sent(ICMP6_TYPE_NS, &any, &tent_snm, &tent, 0), "DAD probe");

	test_ipaddr(&peer, "fc00:5::8");
	test_ipaddr(&peer_snm, "ff02::1:ff00:8");
	next_hop(&peer);
	TEST_ASSERT(nd_sent(ICMP6_TYPE_NS, &tn.ip6, &peer_snm, &peer,
			    ND6_OPTION_TYPE_SOURCE_LLADDR), "resolution, to the solicited-node group");
	nd6_cleanup_netif(&tn.netif);

	test_ip_input(&tn, solicitation(&peer, &tn.ip6, sllao, sizeof(sllao)));
	TEST_ASSERT(advertised(ND6_FLAG_SOLICITED | ND6_FLAG_OVERRIDE, &peer), "answered");
	for (i = 0; i < 100 && neighbor_state(&peer) != ND6_PROBE; i++)
		nd6_tmr();
	nd6_tmr();
	TEST_ASSERT(nd_sent(ICMP6_TYPE_NS, &tn.ip6, &peer, &peer,
			    ND6_OPTION_TYPE_SOURCE_LLADDR), "probe, to the neighbour");
	nd6_cleanup_netif(&tn.netif);

	/* an on-link prefix we hold no address in (RFC 4861 7.2.2) */
	test_ipaddr(&router, "fe80::1");
	test_ipaddr(&far, "fc00:9::5");
	test_ipaddr(&far_snm, "ff02::1:ff00:5");
	memset(&pi, 0, sizeof(pi));
	pi.type = ND6_OPTION_TYPE_PREFIX_INFO;
	pi.length = sizeof(pi) / 8;
	pi.prefix_length = 64;
	pi.flags = ND6_PREFIX_FLAG_ON_LINK;
	pi.valid_lifetime = rte_cpu_to_be_32(3600);
	memcpy(&pi.prefix, ip_2_ip6(&far)->addr, 8);
	test_ip_input(&tn, router_advert(&router, &pi, sizeof(pi)));
	test_netif_drop_tx(&tn);
	next_hop(&far);
	TEST_ASSERT(nd_sent(ICMP6_TYPE_NS, &tn.ip6, &far_snm, &far,
			    ND6_OPTION_TYPE_SOURCE_LLADDR), "resolution in a prefix we hold no address in");
	nd6_cleanup_netif(&tn.netif);

	/* an advertisement draws a solicitation at once while there are
	   some to send */
	test_ipaddr(&ll, "fe80::5");
	test_ipaddr(&allrouters, "ff02::2");
	test_ipaddr(&router_snm, "ff02::1:ff00:1");
	netif_add_ip6_address(&tn.netif, ip_2_ip6(&ll), &idx);
	netif_ip6_addr_set_state(&tn.netif, idx, IP6_ADDR_TENTATIVE);
	nd6_restart_netif(&tn.netif);
	test_ip_input(&tn, router_advert(&router, "", 0));
	TEST_ASSERT(nd_sent(ICMP6_TYPE_RS, &any, &allrouters, NULL, 0),
		    "router solicitation while the link-local address is tentative");
	TEST_ASSERT(nd_sent(ICMP6_TYPE_NS, &tn.ip6, &router_snm, &router,
			    ND6_OPTION_TYPE_SOURCE_LLADDR), "the router resolved from our other address");
	netif_ip6_addr_set_state(&tn.netif, idx, IP6_ADDR_PREFERRED);
	nd6_restart_netif(&tn.netif);
	test_ip_input(&tn, router_advert(&router, "", 0));
	TEST_ASSERT(nd_sent(ICMP6_TYPE_RS, &ll, &allrouters, NULL, ND6_OPTION_TYPE_SOURCE_LLADDR),
		    "router solicitation from the link-local address");

	nd6_cleanup_netif(&tn.netif);
	netif_ip6_addr_set_state(&tn.netif, idx, IP6_ADDR_INVALID);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
}

/* No device sums ICMP: a netif leaving TCP and UDP to the device still
   gets checksummed echo replies, errors and ND messages. */
static void test_icmp_checksum_not_offloaded(void)
{
	u16_t flags = tn.netif.chksum_flags;
	ip_addr_t peer, peer_snm;

	tn.netif.chksum_flags = NETIF_CHECKSUM_GEN_IP;
	echo(&peer4, &tn.ip, 56);
	echo(&peer6, &tn.ip6, 56);
	port_unreachable(&peer4, &tn.ip);
	port_unreachable(&peer6, &tn.ip6);
	test_ipaddr(&peer, "fc00:5::8");
	test_ipaddr(&peer_snm, "ff02::1:ff00:8");
	next_hop(&peer);
	TEST_ASSERT(nd_sent(ICMP6_TYPE_NS, &tn.ip6, &peer_snm, &peer,
			    ND6_OPTION_TYPE_SOURCE_LLADDR), "neighbour solicitation");
	nd6_cleanup_netif(&tn.netif);
	tn.netif.chksum_flags = flags;
}

void test_icmp(void)
{
	test_netif_add(&tn, "192.168.5.1", "255.255.255.0");
	test_netif_add_ip6(&tn, "fc00:5::1");
	test_ipaddr(&peer4, "192.168.5.2");
	test_ipaddr(&peer6, "fc00:5::2");
	tn.capture = 1;

	RUN_TEST(test_icmp_echo_ipv4);
	RUN_TEST(test_icmp_echo_ipv6);
	RUN_TEST(test_icmp_bad_checksum_dropped);
	RUN_TEST(test_icmp_no_echo_to_broadcast);
	RUN_TEST(test_icmp6_echo_from_unspecified);
	RUN_TEST(test_icmp6_loopback_from_the_wire);
	RUN_TEST(test_icmp_port_unreachable_ipv4);
	RUN_TEST(test_icmp_port_unreachable_ipv6);
	RUN_TEST(test_icmp6_static_address_preferred);
	RUN_TEST(test_icmp6_neighbor_solicitation);
	RUN_TEST(test_icmp6_nd_down_and_group_lladdr);
	RUN_TEST(test_ip_input_netif_down);
	RUN_TEST(test_icmp6_dad_simultaneous);
	RUN_TEST(test_icmp_no_error_for_link_broadcast);
	RUN_TEST(test_icmp6_no_error_for_multicast_destination);
	RUN_TEST(test_icmp6_extension_headers);
	RUN_TEST(test_ip6_truncated);
	RUN_TEST(test_icmp_no_error_to_unspecified_source);
	RUN_TEST(test_icmp_protocol_unreachable);
	RUN_TEST(test_icmp_unreach_connect_ipv4);
	RUN_TEST(test_icmp_unreach_connect_ipv6);
	RUN_TEST(test_icmp_unreach_udp_ipv4);
	RUN_TEST(test_icmp_unreach_udp_ipv6);
	RUN_TEST(test_icmp_unreach_link_local);
	RUN_TEST(test_icmp_error_rate_limit);
	RUN_TEST(test_icmp6_packet_too_big);
	RUN_TEST(test_icmp6_packet_too_big_many_destinations);
	RUN_TEST(test_icmp6_neighbor_lladdr_change);
	RUN_TEST(test_icmp6_router_reresolved);
	RUN_TEST(test_icmp6_router_failover);
	RUN_TEST(test_icmp6_router_mtu);
	RUN_TEST(test_icmp6_router_long_option);
	RUN_TEST(test_icmp6_router_lifetime_zero);
	RUN_TEST(test_icmp6_slaac);
	RUN_TEST(test_icmp6_nd_fragmented_ignored);
	RUN_TEST(test_icmp6_redirect);
	RUN_TEST(test_icmp6_redirect_router_and_moved_target);
	RUN_TEST(test_icmp6_neighbor_advertisement);
	RUN_TEST(test_icmp6_reachable_time_bounded);
	RUN_TEST(test_icmp6_router_becomes_host);
	RUN_TEST(test_icmp6_neighbor_cache_full);
	RUN_TEST(test_icmp6_neighbor_cache_scan);
	RUN_TEST(test_icmp6_queue_sent_when_resolved);
	RUN_TEST(test_icmp6_queue_flush_recycles_entry);
	RUN_TEST(test_icmp6_solicitations_sent);
	RUN_TEST(test_icmp_checksum_not_offloaded);

	test_netif_remove(&tn);
}
