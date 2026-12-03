/**
 * @file
 * ICMP - Internet Control Message Protocol
 *
 */

/*
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT
 * SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY
 * OF SUCH DAMAGE.
 *
 * This file is part of the dpIP TCP/IP stack.
 *
 * Author: Adam Dunkels <adam@sics.se>
 *
 */

/* ICMP: echo is answered; destination unreachable, time exceeded and
   parameter problem about our datagrams go to TCP/UDP (ip_icmp_unreach). */

#include "dpip/opt.h"

#include "dpip/icmp.h"
#include "dpip/inet_chksum.h"
#include "dpip/ip.h"
#include "dpip/stats.h"
#include "dpip/ethernet.h"

/* The maximum amount of data from the original packet to return in a dest-unreachable */
#define ICMP_DEST_UNREACH_DATASIZE 8

static void icmp_send_response(struct rte_mbuf *p, u8_t type, u8_t code, u16_t mtu);

/**
 * Processes ICMP input packets, called from ip_input().
 *
 * @param p the ICMP packet, its data pointer at the ICMP header
 * @param inp the netif on which this packet was received
 */
void
icmp_input(struct rte_mbuf *p, struct netif *inp, struct ip_data *ip_data_p)
{
	u8_t type;
	u8_t code;
	struct icmp_echo_hdr *iecho;
	const struct ip_hdr *iphdr_in;
	u16_t hlen;
	const ip4_addr_t *src;

	ICMP_STATS_INC(icmp.recv);

	iphdr_in = ip4_current_header(ip_data_p);
	hlen = IPH_HL_BYTES(iphdr_in);
	if (rte_pktmbuf_data_len(p) < sizeof(u16_t) * 2) {
		DPIP_DEBUGF(ICMP_DEBUG,
			    ("icmp_input: short ICMP (%" U16_F
			     " bytes) received\n", rte_pktmbuf_data_len(p)));
		goto lenerr;
	}
	if (inet_chksum_pbuf(p) != 0) {
		DPIP_DEBUGF(ICMP_DEBUG, ("icmp_input: checksum failed\n"));
		rte_pktmbuf_free(p);
		ICMP_STATS_INC(icmp.chkerr);
		ICMP_STATS_INC(icmp.drop);
		return;
	}

	type = *rte_pktmbuf_mtod(p, u8_t *);
	code = *(rte_pktmbuf_mtod(p, u8_t *) + 1);
	switch (type) {
	case ICMP_ER:
		/* This is OK, echo reply might have been parsed by a raw PCB
		   (as obviously, an echo request has been sent, too). */
		break;
	case ICMP_ECHO:
		/* RFC 1122 3.2.2.6 MAY: not a reflector for broadcast/multicast pings */
		if (ip4_addr_ismulticast(ip4_current_dest_addr(ip_data_p)) ||
		    ip4_addr_isbroadcast(ip4_current_dest_addr(ip_data_p),
					 ip_current_netif(ip_data_p))) {
			ICMP_STATS_INC(icmp.drop);
			break;
		}
		src = ip4_current_dest_addr(ip_data_p);
		DPIP_DEBUGF(ICMP_DEBUG, ("icmp_input: ping\n"));
		if (rte_pktmbuf_pkt_len(p) < sizeof(struct icmp_echo_hdr)) {
			DPIP_DEBUGF(ICMP_DEBUG,
				    ("icmp_input: bad ICMP echo received\n"));
			goto lenerr;
		}
		/* At this point, all checks are OK. */
		/* We generate an answer by switching the dest and src ip addresses,
		 * setting the icmp type to ECHO_RESPONSE and updating the checksum. */
		iecho = rte_pktmbuf_mtod(p, struct icmp_echo_hdr *);
		if (rte_pktmbuf_prepend(p, hlen) == NULL) {
			DPIP_DEBUGF(ICMP_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
				    ("Can't move over header in packet\n"));
		} else {
			err_t ret;
			struct ip_hdr *iphdr =
			    rte_pktmbuf_mtod(p, struct ip_hdr *);
			iphdr->src_addr = ip4_addr_get_u32(src);
			iphdr->dst_addr = ip4_addr_get_u32(ip4_current_src_addr(ip_data_p));
			ICMPH_TYPE_SET(iecho, ICMP_ER);
			/* adjust the checksum (the request's was verified) */
			if (iecho->icmp_cksum >
			    RTE_BE16(0xffffU - (ICMP_ECHO << 8))) {
				iecho->icmp_cksum =
				    (u16_t) (iecho->icmp_cksum +
					     RTE_BE16((u16_t)
						      (ICMP_ECHO << 8))
					     + 1);
			} else {
				iecho->icmp_cksum =
				    (u16_t) (iecho->icmp_cksum +
					     RTE_BE16(ICMP_ECHO << 8));
			}

			/* Set the correct TTL and recalculate the header checksum. */
			IPH_TTL_SET(iphdr, IP_DEFAULT_TTL);
			IPH_CHKSUM_SET(iphdr, 0);
			IF__NETIF_CHECKSUM_ENABLED(inp, NETIF_CHECKSUM_GEN_IP) {
				IPH_CHKSUM_SET(iphdr, inet_chksum(iphdr, hlen));
			}

			ICMP_STATS_INC(icmp.xmit);
			/* increase number of messages attempted to send */
			/* increase number of echo replies attempted to send */

			/* send an ICMP packet */
			ret = ip4_output_if(p, src, DPIP_IP_HDRINCL,
					    IP_DEFAULT_TTL, 0, IP_PROTO_ICMP, inp);
			if (ret != ERR_OK) {
				DPIP_DEBUGF(ICMP_DEBUG,
					    ("icmp_input: ip_output_if returned an error: %s\n",
					     dpip_strerr(ret)));
			}
		}
		break;
	case ICMP_DUR:
	case ICMP_TE:
	case ICMP_PP: {
		/* quoted: the IP header and 8 bytes of our datagram */
		const u8_t *q = rte_pktmbuf_mtod_offset(p, const u8_t *, 8);
		const struct ip_hdr *qh = (const struct ip_hdr *)q;
		u16_t qhlen;

		if (rte_pktmbuf_data_len(p) >= 8 + IP_HLEN + 8 &&
		    (qhlen = IPH_HL_BYTES(qh)) >= IP_HLEN &&
		    rte_pktmbuf_data_len(p) >= 8 + qhlen + 8) {
			const u16_t *ports = (const u16_t *)(q + qhlen);
			ip_addr_t local, remote;

			ip4_addr_set_u32(ip_2_ip4(&local), qh->src_addr);
			IP_SET_TYPE_VAL(local, IPADDR_TYPE_V4);
			ip4_addr_set_u32(ip_2_ip4(&remote), qh->dst_addr);
			IP_SET_TYPE_VAL(remote, IPADDR_TYPE_V4);
			/* RFC 1122 4.2.3.9: unreachable codes 2-4 are hard
			   errors, everything else is transient */
			ip_icmp_unreach(&local, rte_be_to_cpu_16(ports[0]),
					&remote, rte_be_to_cpu_16(ports[1]),
					IPH_PROTO(qh),
					(u32_t)rte_be_to_cpu_16(ports[2]) << 16 |
					rte_be_to_cpu_16(ports[3]),
					type == ICMP_DUR &&
					code >= ICMP_DUR_PROTO && code <= ICMP_DUR_FRAG);
		}
		break;
	}
	default:
		/* source quench, redirect, timestamps, ...: not for us */
		DPIP_DEBUGF(ICMP_DEBUG,
			    ("icmp_input: ICMP type %" S16_F " code %" S16_F
			     " not supported.\n", (s16_t) type, (s16_t) code));
		ICMP_STATS_INC(icmp.proterr);
		ICMP_STATS_INC(icmp.drop);
	}
	rte_pktmbuf_free(p);
	return;
 lenerr:
	rte_pktmbuf_free(p);
	ICMP_STATS_INC(icmp.lenerr);
	return;
}

/**
 * Send an icmp 'destination unreachable' packet, called from ip_input() if
 * the transport layer protocol is unknown and from udp_input() if the local
 * port is not bound.
 *
 * @param p the input packet for which the 'unreachable' should be sent,
 *          p->payload pointing to the IP header
 * @param t type of the 'unreachable' packet
 */
void icmp_dest_unreach(struct rte_mbuf *p, enum icmp_dur_type t)
{
	icmp_send_response(p, ICMP_DUR, t, 0);
}

/* ICMP time exceeded; p's data pointer is at the IP header, p is not consumed. */
void icmp_time_exceeded(struct rte_mbuf *p, enum icmp_te_type t)
{
	icmp_send_response(p, ICMP_TE, t, 0);
}

void icmp_frag_needed(struct rte_mbuf *p, u16_t mtu)
{
	icmp_send_response(p, ICMP_DUR, ICMP_DUR_FRAG, mtu);
}

/* RFC 1122 3.2.2: no error about a link-layer broadcast, a broadcast or
   multicast destination, an ICMP error or a fragment other than the first
   (non-unique sources, 0.0.0.0 included, were dropped by ip4_input) */
static int icmp_error_forbidden(const struct rte_mbuf *p)
{
	const struct ip_hdr *iphdr = rte_pktmbuf_mtod(p, const struct ip_hdr *);
	u16_t hlen = IPH_HL_BYTES(iphdr);
	ip4_addr_t dst = { iphdr->dst_addr };
	u8_t type;

	if (ethernet_rx_broadcast || ip4_addr_ismulticast(&dst) ||
	    ip4_addr_isbroadcast_any(&dst))
		return 1;
	if ((IPH_OFFSET(iphdr) & RTE_BE16(DPIP_IP_OFFMASK)) != 0)
		return 1;
	if (IPH_PROTO(iphdr) != IP_PROTO_ICMP)
		return 0;
	if (rte_pktmbuf_data_len(p) < hlen + 1)
		return 1;
	type = rte_pktmbuf_mtod_offset(p, const u8_t *, hlen)[0];
	return type == ICMP_DUR || type == ICMP_SQ || type == ICMP_RD ||
	       type == ICMP_TE || type == ICMP_PP;
}

/**
 * Send an icmp packet in response to an incoming packet.
 *
 * @param p the input packet for which the 'unreachable' should be sent,
 *          p->payload pointing to the IP header
 * @param type Type of the ICMP header
 * @param code Code of the ICMP header
 */
static void icmp_send_response(struct rte_mbuf *p, u8_t type, u8_t code, u16_t mtu)
{
	struct rte_mbuf *q;
	struct ip_hdr *iphdr;
	struct icmp_hdr *icmphdr;
	ip4_addr_t iphdr_src;
	struct netif *netif;
	u16_t response_pkt_len;

	if (icmp_error_forbidden(p))
		return;
	if (!ip_icmp_error_allowed())
		return;

	/* Keep the IP header (options included) + 8 bytes */
	response_pkt_len = IPH_HL_BYTES(rte_pktmbuf_mtod(p, struct ip_hdr *)) +
			   ICMP_DEST_UNREACH_DATASIZE;
	if (rte_pktmbuf_pkt_len(p) < response_pkt_len) {
		response_pkt_len = rte_pktmbuf_pkt_len(p);
	}

	/* ICMP header + part of original packet */
	q = pbuf_alloc(sizeof(struct icmp_hdr) + response_pkt_len);
	if (q == NULL) {
		DPIP_DEBUGF(ICMP_DEBUG,
			    ("icmp_send_response: failed to allocate pbuf for ICMP packet.\n"));
		return;
	}
	DPIP_ASSERT("check that first pbuf can hold icmp message",
		    (rte_pktmbuf_data_len(q) >=
		     (sizeof(struct icmp_hdr) + response_pkt_len)));

	iphdr = rte_pktmbuf_mtod(p, struct ip_hdr *);
	DPIP_DEBUGF(ICMP_DEBUG,
		    ("icmp_send_response: Sending ICMP type %02X for packet from ",
		     type));
	{
		ip4_addr_t _ts = { .addr = iphdr->src_addr };
		ip4_addr_debug_print_val(ICMP_DEBUG, _ts);
	}
	DPIP_DEBUGF(ICMP_DEBUG, (" to "));
	{
		ip4_addr_t _td = { .addr = iphdr->dst_addr };
		ip4_addr_debug_print_val(ICMP_DEBUG, _td);
	}
	DPIP_DEBUGF(ICMP_DEBUG, ("\n"));

	icmphdr = rte_pktmbuf_mtod(q, struct icmp_hdr *);
	icmphdr->icmp_type = type;
	icmphdr->icmp_code = code;
	icmphdr->icmp_ident = 0;
	icmphdr->icmp_seq_nb = rte_cpu_to_be_16(mtu);	/* RFC 1191: next-hop MTU, else 0 */

	/* copy fields from original packet */
	pbuf_copy_partial(p, icmphdr + 1, response_pkt_len, 0);

	iphdr_src.addr = iphdr->src_addr;
	netif = ip4_route(&iphdr_src);
	if (netif != NULL) {
		/* calculate checksum */
		icmphdr->icmp_cksum = 0;
		icmphdr->icmp_cksum = inet_chksum(icmphdr, rte_pktmbuf_data_len(q));
		ICMP_STATS_INC(icmp.xmit);
		ip4_output_if(q, NULL, &iphdr_src, IP_DEFAULT_TTL, 0, IP_PROTO_ICMP,
			      netif);
	}
	rte_pktmbuf_free(q);
}
