/**
 * @file
 *
 * IPv6 version of ICMP, as per RFC 4443.
 */

/*
 * Copyright (c) 2010 Inico Technologies Ltd.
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
 * Author: Ivan Delamer <delamer@inicotech.com>
 *
 *
 * Please coordinate changes and requests with Ivan Delamer
 * <delamer@inicotech.com>
 */

#include "dpip/opt.h"

#include "dpip/icmp6.h"
#include "dpip/prot/icmp6.h"
#include "dpip/ip6.h"
#include "dpip/ip6_addr.h"
#include "dpip/inet_chksum.h"
#include "dpip/pbuf.h"
#include "dpip/netif.h"
#include "dpip/nd6.h"
#include "dpip/ip.h"
#include "dpip/stats.h"
#include "dpip/ethernet.h"

#include <string.h>

static void icmp6_send_response(struct rte_mbuf *p, struct ip_data *ip_data_p,
				u8_t code, u32_t data, u8_t type);

/**
 * Process an input ICMPv6 message. Called by ip6_input.
 *
 * Will generate a reply for echo requests. Other messages are forwarded
 * to nd6_input, or mld6_input.
 *
 * @param p the mld packet, p->payload pointing to the icmpv6 header
 * @param inp the netif on which this packet was received
 */
void
icmp6_input(struct rte_mbuf *p, struct netif *inp, struct ip_data *ip_data_p)
{
	struct rte_icmp_hdr *icmp6hdr;
	struct rte_mbuf *r;
	const ip6_addr_t *reply_src;

	ICMP6_STATS_INC(icmp6.recv);

	/* Check that ICMPv6 header fits in payload */
	if (rte_pktmbuf_data_len(p) < ICMP6_HLEN) {
		/* drop short packets */
		rte_pktmbuf_free(p);
		ICMP6_STATS_INC(icmp6.lenerr);
		ICMP6_STATS_INC(icmp6.drop);
		return;
	}

	icmp6hdr = rte_pktmbuf_mtod(p, struct rte_icmp_hdr *);

	if (ip6_chksum_pseudo
	    (p, IP6_NEXTH_ICMP6, rte_pktmbuf_pkt_len(p),
	     ip6_current_src_addr(ip_data_p),
	     ip6_current_dest_addr(ip_data_p)) != 0) {
		/* Checksum failed */
		rte_pktmbuf_free(p);
		ICMP6_STATS_INC(icmp6.chkerr);
		ICMP6_STATS_INC(icmp6.drop);
		return;
	}

	switch (icmp6hdr->icmp_type) {
	case ICMP6_TYPE_NA:	/* Neighbor advertisement */
	case ICMP6_TYPE_NS:	/* Neighbor solicitation */
	case ICMP6_TYPE_RA:	/* Router advertisement */
	case ICMP6_TYPE_RD:	/* Redirect */
		/* RFC 6980 5: not with a Fragment header, which hides them
		   from a switch's RA-Guard */
		if (ip_data_p->current_ip6_fragmented) {
			ICMP6_STATS_INC(icmp6.proterr);
			ICMP6_STATS_INC(icmp6.drop);
			break;
		}
		/* fall through */
	case ICMP6_TYPE_PTB:	/* Packet too big */
		nd6_input(p, ip_data_p, inp);
		return;
	case ICMP6_TYPE_RS:
		break;
	case ICMP6_TYPE_DUR:
	case ICMP6_TYPE_TE:
	case ICMP6_TYPE_PP:
	default:
		if (icmp6hdr->icmp_type >= 128) {
			/* unknown informational message */
			ICMP6_STATS_INC(icmp6.proterr);
			ICMP6_STATS_INC(icmp6.drop);
			break;
		}
		/* an error message, known or not (RFC 4443 2.4(d)); quoted: the
		   IPv6 header and 8 bytes of our datagram, an extension header in
		   between is not followed */
		if (rte_pktmbuf_data_len(p) >= ICMP6_HLEN + IP6_HLEN + 8) {
			const struct dpip_ip6_hdr *qh =
			    rte_pktmbuf_mtod_offset(p, const struct dpip_ip6_hdr *, ICMP6_HLEN);
			const u16_t *ports =
			    rte_pktmbuf_mtod_offset(p, const u16_t *, ICMP6_HLEN + IP6_HLEN);
			ip_addr_t local, remote;

			ip_addr_copy_from_ip6_packed(local, IP6HDR_SRC(qh));
			ip_addr_copy_from_ip6_packed(remote, IP6HDR_DEST(qh));
			ip6_addr_assign_zone(ip_2_ip6(&local), IP6_UNKNOWN, inp);
			ip6_addr_assign_zone(ip_2_ip6(&remote), IP6_UNKNOWN, inp);
			ip_icmp_unreach(&local, rte_be_to_cpu_16(ports[0]),
					&remote, rte_be_to_cpu_16(ports[1]), IP6H_NEXTH(qh),
					(u32_t)rte_be_to_cpu_16(ports[2]) << 16 |
					rte_be_to_cpu_16(ports[3]),
					icmp6hdr->icmp_type == ICMP6_TYPE_DUR &&
					(icmp6hdr->icmp_code == ICMP6_DUR_PORT ||
					 icmp6hdr->icmp_code == ICMP6_DUR_PROHIBITED));
		}
		break;
	case ICMP6_TYPE_EREQ:
		/* :: is only a source for DAD; there is nobody to answer */
		if (ip6_addr_isany(ip6_current_src_addr(ip_data_p)))
			break;
		/* The request becomes the reply in place: the headers in front
		   of it are ours to overwrite, and it may be a chain. */
		r = p;

		/* Determine reply source IPv6 address. */
		if (ip6_addr_ismulticast(ip6_current_dest_addr(ip_data_p))) {
			reply_src =
			    ip_2_ip6(ip6_select_source_address
				     (inp, ip6_current_src_addr(ip_data_p)));
			if (reply_src == NULL) {
				ICMP6_STATS_INC(icmp6.rterr);
				break;
			}
		} else
		{
			reply_src = ip6_current_dest_addr(ip_data_p);
		}

		/* Set fields in reply. */
		rte_pktmbuf_mtod(r, struct rte_icmp_hdr *)->icmp_type =
		    ICMP6_TYPE_EREP;
		rte_pktmbuf_mtod(r, struct rte_icmp_hdr *)->icmp_cksum = 0;
		rte_pktmbuf_mtod(r, struct rte_icmp_hdr *)->icmp_cksum =
		    ip6_chksum_pseudo(r, IP6_NEXTH_ICMP6,
				      rte_pktmbuf_pkt_len(r), reply_src,
				      ip6_current_src_addr(ip_data_p));

		/* Send reply. */
		ICMP6_STATS_INC(icmp6.xmit);
		ip6_output_if(r, reply_src, ip6_current_src_addr(ip_data_p),
			      DPIP_ICMP6_HL, 0, IP6_NEXTH_ICMP6, inp);
		break;
	}

	rte_pktmbuf_free(p);
}

/**
 * Send an icmpv6 'destination unreachable' packet.
 *
 * This function must be used only in direct response to a packet that is being
 * received right now. Otherwise, address zones would be lost.
 *
 * @param p the input packet for which the 'unreachable' should be sent,
 *          p->payload pointing to the IPv6 header
 * @param c ICMPv6 code for the unreachable type
 */
void
icmp6_dest_unreach(struct rte_mbuf *p, struct ip_data *ip_data_p,
		   enum icmp6_dur_code c)
{
	icmp6_send_response(p, ip_data_p, c, 0, ICMP6_TYPE_DUR);
}

/**
 * Send an icmpv6 'packet too big' packet.
 *
 * This function must be used only in direct response to a packet that is being
 * received right now. Otherwise, address zones would be lost.
 *
 * @param p the input packet for which the 'packet too big' should be sent,
 *          p->payload pointing to the IPv6 header
 * @param mtu the maximum mtu that we can accept
 */
void
icmp6_packet_too_big(struct rte_mbuf *p, struct ip_data *ip_data_p, u32_t mtu)
{
	icmp6_send_response(p, ip_data_p, 0, mtu, ICMP6_TYPE_PTB);
}

/**
 * Send an icmpv6 'time exceeded' packet.
 *
 * This function must be used only in direct response to a packet that is being
 * received right now. Otherwise, address zones would be lost.
 *
 * @param p the input packet for which the 'time exceeded' should be sent,
 *          p->payload pointing to the IPv6 header
 * @param c ICMPv6 code for the time exceeded type
 */
void
icmp6_time_exceeded(struct rte_mbuf *p, struct ip_data *ip_data_p,
		    enum icmp6_te_code c)
{
	icmp6_send_response(p, ip_data_p, c, 0, ICMP6_TYPE_TE);
}

/**
 * Send an icmpv6 'parameter problem' packet.
 *
 * This function must be used only in direct response to a packet that is being
 * received right now. Otherwise, address zones would be lost and the calculated
 * offset would be wrong (calculated against ip6_current_header()).
 *
 * @param p the input packet for which the 'param problem' should be sent,
 *          p->payload pointing to the IP header
 * @param c ICMPv6 code for the param problem type
 * @param pointer the pointer to the byte where the parameter is found
 */
void
icmp6_param_problem(struct rte_mbuf *p, struct ip_data *ip_data_p,
		    enum icmp6_pp_code c, const void *pointer)
{
	const u8_t *hdr = (const u8_t *)ip6_current_header(ip_data_p);
	const u8_t *data = rte_pktmbuf_mtod(p, const u8_t *);
	u32_t pointer_u32 = (u32_t)((const u8_t *)pointer - hdr);
	u16_t walked;

	/* The caller's header walk may have moved p past the IPv6 header;
	   the quote starts at it, which is what the pointer counts from. */
	if (hdr < (const u8_t *)p->buf_addr || hdr > data)
		return;
	walked = (u16_t)(data - hdr);
	if (rte_pktmbuf_prepend(p, walked) == NULL)
		return;
	icmp6_send_response(p, ip_data_p, c, pointer_u32, ICMP6_TYPE_PP);
	rte_pktmbuf_adj(p, walked);
}

/**
 * Send an ICMPv6 packet in response to an incoming packet.
 * The packet is sent *to* ip_current_src_addr() on ip_current_netif().
 *
 * @param p the input packet for which the response should be sent,
 *          p->payload pointing to the IPv6 header
 * @param code Code of the ICMPv6 header
 * @param data Additional 32-bit parameter in the ICMPv6 header
 * @param type Type of the ICMPv6 header
 */
static void
icmp6_send_response(struct rte_mbuf *p, struct ip_data *ip_data_p,
		    u8_t code, u32_t data, u8_t type)
{
	const struct ip6_addr *reply_src, *reply_dest;
	struct netif *netif = ip_current_netif(ip_data_p);
	struct rte_mbuf *q;
	struct rte_icmp_hdr *icmp6hdr;
	u16_t datalen = RTE_MIN(rte_pktmbuf_pkt_len(p),
				(unsigned)(IP6_MIN_MTU_LENGTH - IP6_HLEN - ICMP6_HLEN));

	DPIP_ASSERT("icmpv6 packet not a direct response", netif != NULL);
	reply_dest = ip6_current_src_addr(ip_data_p);
	/* RFC 4443 2.4(e): no error about a link-layer broadcast or multicast,
	   or a packet to a multicast address (but for Packet Too Big, and
	   Parameter Problem code 2, which an option's action bits ask for even
	   then: RFC 8200 4.2), nor to a source that names no single node */
	if (((ethernet_rx_broadcast ||
	      ip6_addr_ismulticast(ip6_current_dest_addr(ip_data_p))) &&
	     type != ICMP6_TYPE_PTB &&
	     !(type == ICMP6_TYPE_PP && code == ICMP6_PP_OPTION)) ||
	    ip6_addr_isany(reply_dest) || ip6_addr_ismulticast(reply_dest))
		return;

	/* Select an address to use as source. */
	reply_src = ip_2_ip6(ip6_select_source_address(netif, reply_dest));
	if (reply_src == NULL) {
		ICMP6_STATS_INC(icmp6.rterr);
		return;
	}
	if (!ip_icmp_error_allowed())
		return;

	/* ICMPv6 header + datalen (as much of the offending packet as possible) */
	q = pbuf_alloc(ICMP6_HLEN + datalen);
	if (q == NULL) {
		DPIP_DEBUGF(ICMP_DEBUG,
			    ("icmp_time_exceeded: failed to allocate pbuf for ICMPv6 packet.\n"));
		ICMP6_STATS_INC(icmp6.memerr);
		return;
	}
	DPIP_ASSERT("check that first pbuf can hold icmp6 header",
		    (rte_pktmbuf_data_len(q) >= (ICMP6_HLEN)));

	icmp6hdr = rte_pktmbuf_mtod(q, struct rte_icmp_hdr *);
	icmp6hdr->icmp_type = type;
	icmp6hdr->icmp_code = code;
	/* the 32-bit field after the checksum (MTU, pointer, or unused) */
	icmp6hdr->icmp_ident = rte_cpu_to_be_16((u16_t)(data >> 16));
	icmp6hdr->icmp_seq_nb = rte_cpu_to_be_16((u16_t)data);

	/* copy fields from original packet */
	pbuf_copy_partial(p, icmp6hdr + 1, datalen, 0);

	/* calculate checksum */
	icmp6hdr->icmp_cksum = 0;
	icmp6hdr->icmp_cksum =
	    ip6_chksum_pseudo(q, IP6_NEXTH_ICMP6,
			      rte_pktmbuf_pkt_len(q), reply_src,
			      reply_dest);

	ICMP6_STATS_INC(icmp6.xmit);
	ip6_output_if(q, reply_src, reply_dest, DPIP_ICMP6_HL, 0,
		      IP6_NEXTH_ICMP6, netif);
	rte_pktmbuf_free(q);
}
