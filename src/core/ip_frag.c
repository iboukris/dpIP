/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 */

#include "dpip/opt.h"
#include "dpip/sys.h"
#include "dpip/debug.h"
#include "dpip/ip_frag.h"
#include "dpip/pbuf.h"
#include "dpip/init.h"
#include "dpip/netif.h"
#include "dpip/stats.h"
#include "dpip/prot/ip4.h"
#include "dpip/prot/ip6.h"
#include "dpip/icmp.h"
#include "dpip/icmp6.h"
#include "dpip/ip6.h"
#include "dpip/ip.h"

#include <rte_ip.h>
#include <rte_ip_frag.h>
#include <rte_cycles.h>
#include <rte_lcore.h>

/* Reassembly state is per stack instance. */
#define FRAG_BUCKET_ENTRIES  4

static __thread struct rte_ip_frag_tbl *frag_tbl;
static __thread struct rte_ip_frag_death_row death_row;

int ip_frag_init(void)
{
	frag_tbl = rte_ip_frag_table_create(IP_REASS_MAX_ENTRIES, FRAG_BUCKET_ENTRIES,
					    IP_REASS_MAX_ENTRIES,
					    rte_get_tsc_hz() * IP_REASS_MAXAGE,
					    rte_socket_id());
	if (frag_tbl == NULL) {
		DPIP_LOG(ERR, "rte_ip_frag_table_create failed\n");
		return -ENOMEM;
	}
	memset(&death_row, 0, sizeof(death_row));
	return 0;
}

/* RFC 1122 3.3.2 / RFC 8200 4.5: the sender of a datagram whose first
   fragment arrived but which never completed hears about it, unless it
   went to a broadcast or multicast address or was an ICMP error itself
   (RFC 1122 3.2.2, RFC 4443 2.4(e)). */
static void ip_frag_timed_out(struct rte_mbuf *p)
{
	const u8_t *b = rte_pktmbuf_mtod(p, const u8_t *);

	if ((b[0] >> 4) == 4) {
		icmp_time_exceeded(p, ICMP_TE_FRAG);	/* icmp_send_response applies 3.2.2 */
	} else if ((b[0] >> 4) == 6 && rte_pktmbuf_data_len(p) >= IP6_HLEN + 8) {
		const struct rte_ipv6_hdr *iph = (const struct rte_ipv6_hdr *)b;
		const struct rte_ipv6_fragment_ext *fh = (const struct rte_ipv6_fragment_ext *)(iph + 1);
		struct ip_data ipd = { 0 };

		if (iph->proto != IP6_NEXTH_FRAGMENT || (rte_be_to_cpu_16(fh->frag_data) & ~7) != 0)
			return;
		if (iph->dst_addr.a[0] == 0xff)
			return;		/* multicast */
		if (fh->next_header == IP6_NEXTH_ICMP6 &&
		    (rte_pktmbuf_data_len(p) < IP6_HLEN + 8 + 1u ||
		     b[IP6_HLEN + 8] < 128))
			return;		/* an ICMPv6 error, or too short to tell */
		ipd.current_ip6_header = (struct dpip_ip6_hdr *)iph;
		ip_addr_copy_from_ip6_packed(ipd.current_iphdr_src, IP6HDR_SRC(iph));
		ip_addr_copy_from_ip6_packed(ipd.current_iphdr_dest, IP6HDR_DEST(iph));
		ipd.current_netif = ip6_route(IP6_ADDR_ANY6, ip_2_ip6(&ipd.current_iphdr_src));
		if (ipd.current_netif == NULL)
			return;
		ip6_addr_assign_zone(ip_2_ip6(&ipd.current_iphdr_src), IP6_UNICAST, ipd.current_netif);
		ip6_addr_assign_zone(ip_2_ip6(&ipd.current_iphdr_dest), IP6_UNKNOWN, ipd.current_netif);
		icmp6_time_exceeded(p, &ipd, ICMP6_TE_FRAG);
	}
}

void ip_frag_expire(uint64_t now_cycles)
{
	unsigned i;

	rte_ip_frag_table_del_expired_entries(frag_tbl, &death_row, now_cycles);
	for (i = 0; i < death_row.cnt; i++)
		ip_frag_timed_out(death_row.row[i]);
	rte_ip_frag_free_death_row(&death_row, 0);
}

void ip_frag_tmr(void)
{
	ip_frag_expire(rte_rdtsc());
}

void ip_frag_flush(void)
{
	int i;

	/* everything is expired at the end of time; the death row holds
	   32 datagrams, so expire in rounds until nothing is left */
	for (i = 0; i < IP_REASS_MAX_ENTRIES; i++) {
		rte_ip_frag_table_del_expired_entries(frag_tbl, &death_row, UINT64_MAX);
		if (death_row.cnt == 0)
			break;
		rte_ip_frag_free_death_row(&death_row, 0);
	}
}

void ip_frag_fini(void)
{
	if (frag_tbl == NULL)
		return;
	ip_frag_flush();
	rte_ip_frag_table_destroy(frag_tbl);
	frag_tbl = NULL;
}

/* Whether a packet of len bytes, hlen of them unfragmentable headers,
   splits into at most RTE_LIBRTE_IP_FRAG_MAX_FRAG fragments of mtu bytes
   (fhlen: a fragment header added to each).  DPDK's own check truncates
   the length to 16 bits and then overruns the output array. */
static int frag_fits(u32_t len, u32_t hlen, u32_t fhlen, u16_t mtu)
{
	u32_t per_frag;

	if (mtu <= hlen + fhlen + 8)
		return 0;
	per_frag = (mtu - hlen - fhlen) & ~7U;
	return len - hlen <= per_frag * RTE_LIBRTE_IP_FRAG_MAX_FRAG;
}

/* Whether a fragment may be held: a flood of them would pin
   IP_REASS_MAX_ENTRIES x RTE_LIBRTE_IP_FRAG_MAX_FRAG mbufs for
   IP_REASS_MAXAGE seconds, so none is kept while its pool is below an
   eighth free; reception goes on for everybody, the sender resends. */
static int reass_room(const struct rte_mbuf *p)
{
	return !pbuf_pool_short(p);
}

/* A fragment the table has no entry left for comes back alone on the
   death row, and IP_REASS_MAX_ENTRIES lone first fragments would have
   every sender's refused until they time out.  The oldest datagram goes
   instead: all are expired at the end of time, into a death row with room
   for one's fragments only (the next oldest follow while theirs fit).
   It did not time out, and a flood's sources are forged: no Time
   Exceeded.  1 when p is to be offered again. */
static int reass_make_room(struct rte_mbuf *p)
{
	const uint32_t full = RTE_IP_FRAG_DEATH_ROW_MBUF_LEN - RTE_LIBRTE_IP_FRAG_MAX_FRAG;
	struct rte_ip_frag_death_row dr;

	if (death_row.cnt != 1 || death_row.row[0] != p)
		return 0;
	if (rte_pktmbuf_pkt_len(p) <= p->l3_len)
		return 0;	/* without payload: refused for itself */
	dr.cnt = full;
	rte_ip_frag_table_del_expired_entries(frag_tbl, &dr, UINT64_MAX);
	if (dr.cnt == full)
		return 0;
	while (dr.cnt > full)
		rte_pktmbuf_free(dr.row[--dr.cnt]);
	death_row.cnt = 0;	/* p is the caller's again */
	return 1;
}

struct rte_mbuf *ip4_reass(struct rte_mbuf *p)
{
	struct rte_ipv4_hdr *iph = rte_pktmbuf_mtod(p, struct rte_ipv4_hdr *);
	struct rte_mbuf *m;

	if (!reass_room(p)) {
		rte_pktmbuf_free(p);
		IP_STATS_INC(ip.memerr);
		IP_STATS_INC(ip.drop);
		return NULL;
	}
	p->l2_len = 0;
	p->l3_len = (iph->version_ihl & RTE_IPV4_HDR_IHL_MASK) * RTE_IPV4_IHL_MULTIPLIER;
	m = rte_ipv4_frag_reassemble_packet(frag_tbl, &death_row, p, rte_rdtsc(), iph);
	if (m == NULL && reass_make_room(p))
		m = rte_ipv4_frag_reassemble_packet(frag_tbl, &death_row, p, rte_rdtsc(), iph);
	rte_ip_frag_free_death_row(&death_row, 0);
	if (m == NULL)
		return NULL;
	/* DPDK does not check the result fits the 16-bit total length */
	if (rte_pktmbuf_pkt_len(m) > 0xFFFF) {
		rte_pktmbuf_free(m);
		IP_STATS_INC(ip.lenerr);
		IP_STATS_INC(ip.drop);
		return NULL;
	}
	/* DPDK rewrites length/flags and zeroes the checksum; a device's L4
	   verdict on the first fragment says nothing about the datagram */
	iph = rte_pktmbuf_mtod(m, struct rte_ipv4_hdr *);
	iph->hdr_checksum = rte_ipv4_cksum(iph);
	m->ol_flags &= ~RTE_MBUF_F_RX_L4_CKSUM_MASK;
	return m;
}

struct rte_mbuf *ip6_reass(struct rte_mbuf *p)
{
	struct rte_ipv6_hdr *iph = rte_pktmbuf_mtod(p, struct rte_ipv6_hdr *);
	struct rte_ipv6_fragment_ext *fh = (struct rte_ipv6_fragment_ext *)(iph + 1);
	struct rte_mbuf *m;

	if (!reass_room(p)) {
		rte_pktmbuf_free(p);
		IP6_STATS_INC(ip6.memerr);
		IP6_STATS_INC(ip6.drop);
		return NULL;
	}
	p->l2_len = 0;
	p->l3_len = sizeof(*iph) + sizeof(*fh);
	m = rte_ipv6_frag_reassemble_packet(frag_tbl, &death_row, p, rte_rdtsc(), iph, fh);
	if (m == NULL && reass_make_room(p))
		m = rte_ipv6_frag_reassemble_packet(frag_tbl, &death_row, p, rte_rdtsc(), iph, fh);
	rte_ip_frag_free_death_row(&death_row, 0);
	if (m == NULL)
		return NULL;
	/* the payload length is 16 bits too */
	if (rte_pktmbuf_pkt_len(m) > sizeof(*iph) + 0xFFFF) {
		rte_pktmbuf_free(m);
		IP6_STATS_INC(ip6.lenerr);
		IP6_STATS_INC(ip6.drop);
		return NULL;
	}
	m->ol_flags &= ~RTE_MBUF_F_RX_L4_CKSUM_MASK;
	return m;
}

/* DPDK's fragmenter attaches a segment to each input segment it comes to,
   also to one with nothing left in it: a head mbuf that held only the IP
   header (a RAW payload sent behind a header mbuf).  Some PMDs refuse a
   frame with an empty segment. */
static void frag_drop_empty_segs(struct rte_mbuf *frag)
{
	struct rte_mbuf *prev = frag, *seg;

	while ((seg = prev->next) != NULL) {
		if (rte_pktmbuf_data_len(seg) != 0) {
			prev = seg;
			continue;
		}
		prev->next = seg->next;
		frag->nb_segs--;
		rte_pktmbuf_free_seg(seg);
	}
}

err_t ip4_frag_output(struct netif *netif, struct rte_mbuf *p,
		      const ip4_addr_t *dest)
{
	struct rte_mbuf *frags[RTE_LIBRTE_IP_FRAG_MAX_FRAG];
	int32_t n, i;
	err_t err = ERR_OK;
	u32_t hlen = (rte_pktmbuf_mtod(p, struct rte_ipv4_hdr *)->version_ihl &
		      RTE_IPV4_HDR_IHL_MASK) * RTE_IPV4_IHL_MULTIPLIER;

	if (rte_pktmbuf_pkt_len(p) > 0xFFFF ||
	    !frag_fits(rte_pktmbuf_pkt_len(p), hlen, 0, netif->mtu)) {
		IP_STATS_INC(ip.drop);
		return ERR_VAL;
	}
	n = rte_ipv4_fragment_packet(p, frags, RTE_DIM(frags), netif->mtu,
				     dpip_pktmbuf_pool, dpip_pktmbuf_pool);
	if (n < 0) {
		DPIP_DEBUGF(IP_DEBUG, ("ip4_frag_output: %d\n", (int)n));
		IP_STATS_INC(ip.drop);
		return n == -ENOTSUP ? ERR_VAL : ERR_MEM;
	}
	for (i = 0; i < n; i++) {
		struct rte_ipv4_hdr *iph = rte_pktmbuf_mtod(frags[i], struct rte_ipv4_hdr *);

		frag_drop_empty_segs(frags[i]);
		iph->hdr_checksum = 0;
		frags[i]->ol_flags &= ~RTE_MBUF_F_TX_OFFLOAD_MASK;
		IF__NETIF_CHECKSUM_ENABLED(netif, NETIF_CHECKSUM_GEN_IP) {
			iph->hdr_checksum = rte_ipv4_cksum(iph);
		} else {
			frags[i]->ol_flags |= RTE_MBUF_F_TX_IPV4 | RTE_MBUF_F_TX_IP_CKSUM;
			/* its own: later fragments carry only the copied options */
			frags[i]->l3_len = (iph->version_ihl & RTE_IPV4_HDR_IHL_MASK) *
					   RTE_IPV4_IHL_MULTIPLIER;
		}
		if (err == ERR_OK)
			err = netif->output(netif, frags[i], dest);
		rte_pktmbuf_free(frags[i]);	/* the driver holds its own reference */
	}
	return err;
}

err_t ip6_frag_output(struct netif *netif, struct rte_mbuf *p,
		      const ip6_addr_t *dest, u16_t mtu)
{
	struct rte_mbuf *frags[RTE_LIBRTE_IP_FRAG_MAX_FRAG];
	int32_t n, i;
	err_t err = ERR_OK;
	u32_t id = DPIP_RAND();	/* unpredictable: RFC 7739 */

	if (rte_pktmbuf_pkt_len(p) > sizeof(struct rte_ipv6_hdr) + 0xFFFF ||
	    !frag_fits(rte_pktmbuf_pkt_len(p), sizeof(struct rte_ipv6_hdr),
		       sizeof(struct rte_ipv6_fragment_ext), mtu)) {
		IP6_STATS_INC(ip6.drop);
		return ERR_VAL;
	}
	n = rte_ipv6_fragment_packet(p, frags, RTE_DIM(frags), mtu,
				     dpip_pktmbuf_pool, dpip_pktmbuf_pool);
	if (n < 0) {
		DPIP_DEBUGF(IP6_DEBUG, ("ip6_frag_output: %d\n", (int)n));
		IP6_STATS_INC(ip6.drop);
		return ERR_MEM;
	}
	for (i = 0; i < n; i++) {
		/* DPDK leaves the identification at 0; the fragment header
		   directly follows the base header in every fragment */
		struct rte_ipv6_hdr *iph = rte_pktmbuf_mtod(frags[i], struct rte_ipv6_hdr *);
		struct rte_ipv6_fragment_ext *fh = (struct rte_ipv6_fragment_ext *)(iph + 1);

		frag_drop_empty_segs(frags[i]);
		fh->id = id;
		frags[i]->ol_flags &= ~RTE_MBUF_F_TX_OFFLOAD_MASK;
		if (err == ERR_OK)
			err = netif->output_ip6(netif, frags[i], dest);
		rte_pktmbuf_free(frags[i]);
	}
	return err;
}
