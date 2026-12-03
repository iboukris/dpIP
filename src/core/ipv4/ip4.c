/**
 * @file
 * This is the IPv4 layer implementation for incoming and outgoing IP traffic.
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

#include "dpip/opt.h"
#include "dpip/sys.h"

#include "dpip/ip.h"
#include "dpip/inet_chksum.h"
#include "dpip/ethernet.h"
#include "dpip/netif.h"
#include "dpip/icmp.h"
#include "dpip/udp.h"
#include "dpip/raw.h"
#include "dpip/priv/tcp_priv.h"
#include "dpip/stats.h"
#include "dpip/prot/udp.h"
#include "dpip/ip_frag.h"

#include <string.h>



/**
 * Finds the appropriate network interface for a given IP address. It
 * searches the list of network interfaces linearly. A match is found
 * if the masked IP address of the network interface equals the masked
 * IP address given to the function.
 *
 * @param dest the destination IP address for which to find the route
 * @return the netif on which to send to reach dest
 */
struct netif *ip4_route(const ip4_addr_t *dest)
{
	struct netif *netif;

	/* iterate through netifs */
	NETIF_FOREACH(netif) {
		/* is the netif up, does it have a link and a valid address? */
		if (netif_is_up(netif) && netif_is_link_up(netif)
		    && !ip4_addr_isany_val(*netif_ip4_addr(netif))) {
			/* network mask matches? */
			if (ip4_addr_net_eq
			    (dest, netif_ip4_addr(netif),
			     netif_ip4_netmask(netif))) {
				/* return netif on which to forward IP packet */
				return netif;
			}
			/* gateway matches on a non broadcast interface? (i.e. peer in a point to point interface) */
			if (((netif->flags & NETIF_FLAG_BROADCAST) == 0)
			    && ip4_addr_eq(dest, netif_ip4_gw(netif))) {
				/* return netif on which to forward IP packet */
				return netif;
			}
		}
	}


	if ((netif_default == NULL) || !netif_is_up(netif_default)
	    || !netif_is_link_up(netif_default)
	    || ip4_addr_isany_val(*netif_ip4_addr(netif_default))
	    || ip4_addr_isloopback(dest)) {
		/* No matching netif found and default netif is not usable. */
		DPIP_DEBUGF(IP_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
			    ("ip4_route: No route to %" U16_F ".%" U16_F ".%"
			     U16_F ".%" U16_F "\n", ip4_addr1_16(dest),
			     ip4_addr2_16(dest), ip4_addr3_16(dest),
			     ip4_addr4_16(dest)));
		IP_STATS_INC(ip.rterr);
		return NULL;
	}

	return netif_default;
}

/* a broadcast address of any netif is no host's (weak host model) */
int ip4_addr_isbroadcast_any(const ip4_addr_t *a)
{
	struct netif *netif;

	NETIF_FOREACH(netif)
		if (ip4_addr_isbroadcast(a, netif))
			return 1;
	return 0;
}


/** Return true if the current input packet should be accepted on this netif */
static int ip4_input_accept(struct netif *netif, struct ip_data *ip_data_p)
{
	DPIP_DEBUGF(IP_DEBUG,
		    ("ip_input: iphdr->dest 0x%" X32_F " netif->ip_addr 0x%"
		     X32_F " (0x%" X32_F ", 0x%" X32_F ", 0x%" X32_F ")\n",
		     ip4_addr_get_u32(ip4_current_dest_addr(ip_data_p)),
		     ip4_addr_get_u32(netif_ip4_addr(netif)),
		     ip4_addr_get_u32(ip4_current_dest_addr(ip_data_p)) &
		     ip4_addr_get_u32(netif_ip4_netmask(netif)),
		     ip4_addr_get_u32(netif_ip4_addr(netif)) &
		     ip4_addr_get_u32(netif_ip4_netmask(netif)),
		     ip4_addr_get_u32(ip4_current_dest_addr(ip_data_p)) &
		     ~ip4_addr_get_u32(netif_ip4_netmask(netif))));

	/* interface is up and configured? */
	if ((netif_is_up(netif))
	    && (!ip4_addr_isany_val(*netif_ip4_addr(netif)))) {
		/* unicast to this interface address? */
		if (ip4_addr_eq
		    (ip4_current_dest_addr(ip_data_p), netif_ip4_addr(netif)) ||
		    /* or broadcast on this interface network address? */
		    ip4_addr_isbroadcast(ip4_current_dest_addr(ip_data_p),
					 netif)) {
			DPIP_DEBUGF(IP_DEBUG,
				    ("ip4_input: packet accepted on interface %c%c\n",
				     netif->name[0], netif->name[1]));
			/* accept on this netif */
			return 1;
		}
	}
	return 0;
}

/* Forward a packet that is not for us: decrement TTL, refresh the header
   checksum, route (back out the input netif is allowed) and send,
   fragmenting if the next hop's MTU requires it.  Consumes p. */
static void ip4_forward(struct rte_mbuf *p, struct ip_data *ipd)
{
	struct ip_hdr *iphdr = rte_pktmbuf_mtod(p, struct ip_hdr *);
	const ip4_addr_t *dest = ip4_current_dest_addr(ipd);
	struct netif *netif;
	int frag;

	if (ip4_addr_islinklocal(dest) || ip4_addr_isloopback(dest) ||
	    ip4_addr_islinklocal(ip4_current_src_addr(ipd)))
		goto drop;
	netif = ip4_route(dest);	/* counts ip.rterr itself */
	if (netif == NULL) {
		/* RFC 1812 5.2.7.1 */
		icmp_dest_unreach(p, ICMP_DUR_NET);
		goto drop;
	}
	if (IPH_TTL(iphdr) <= 1) {
		icmp_time_exceeded(p, ICMP_TE_TTL);
		goto drop;
	}
	frag = netif->mtu && rte_pktmbuf_pkt_len(p) > netif->mtu;
	/* before touching the header: the error quotes it as received */
	if (frag && (IPH_OFFSET(iphdr) & RTE_BE16(DPIP_IP_DF))) {
		icmp_frag_needed(p, netif->mtu);
		goto drop;
	}
	IPH_TTL_SET(iphdr, IPH_TTL(iphdr) - 1);
	IPH_CHKSUM_SET(iphdr, 0);
	IF__NETIF_CHECKSUM_ENABLED(netif, NETIF_CHECKSUM_GEN_IP) {
		IPH_CHKSUM_SET(iphdr, inet_chksum(iphdr, IPH_HL_BYTES(iphdr)));
	}
	/* the payload is somebody else's: only our header for the device,
	   and a checksum the receiving one left undone */
	p->ol_flags &= ~RTE_MBUF_F_TX_L4_MASK;
	if ((IPH_OFFSET(iphdr) & RTE_BE16(DPIP_IP_OFFMASK | DPIP_IP_MF)) == 0)
		ip_forward_cksum_l4(p, IPH_HL_BYTES(iphdr), 0, IPH_PROTO(iphdr));
	ip_tx_cksum_prepare(netif, p, IPH_HL_BYTES(iphdr), 0, frag);
	IP_STATS_INC(ip.xmit);
	if (frag) {
		ip4_frag_output(netif, p, dest);
	} else {
		netif->output(netif, p, dest);
	}
	rte_pktmbuf_free(p);
	return;
drop:
	IP_STATS_INC(ip.drop);
	rte_pktmbuf_free(p);
}

static err_t ip4_input_deliver(struct rte_mbuf *p, struct netif *inp)
{
	const struct ip_hdr *iphdr;
	struct netif *netif;
	u16_t iphdr_hlen;
	u16_t iphdr_len;
	raw_input_state_t raw_status;
	enum dpip_rx_cksum rx;
	struct ip_data ip_data = { 0 };	/* the v6 header pointer tells the version apart */

	IP_STATS_INC(ip.recv);

	/* a netif that is down receives nothing: not, by the weak host
	   model, for another netif's address either */
	if (!netif_is_up(inp)) {
		rte_pktmbuf_free(p);
		IP_STATS_INC(ip.drop);
		return ERR_OK;
	}

	/* identify the IP header */
	iphdr = rte_pktmbuf_mtod(p, struct ip_hdr *);
	if (IPH_V(iphdr) != 4) {
		DPIP_DEBUGF(IP_DEBUG | DPIP_DBG_LEVEL_WARNING,
			    ("IP packet dropped due to bad version number %"
			     U16_F "\n", (u16_t) IPH_V(iphdr)));
		rte_pktmbuf_free(p);
		IP_STATS_INC(ip.err);
		IP_STATS_INC(ip.drop);
		return ERR_OK;
	}

	/* obtain IP header length in bytes */
	iphdr_hlen = IPH_HL_BYTES(iphdr);
	/* obtain ip length in bytes */
	iphdr_len = rte_be_to_cpu_16(IPH_LEN(iphdr));

	/* Trim pbuf. This is especially required for packets < 60 bytes. */
	if (iphdr_len < rte_pktmbuf_pkt_len(p)) {
		pbuf_realloc(p, iphdr_len);
	}

	/* header length exceeds first mbuf length, or ip length exceeds total mbuf length? */
	if ((iphdr_hlen > rte_pktmbuf_data_len(p))
	    || (iphdr_len > rte_pktmbuf_pkt_len(p)) || (iphdr_hlen < IP_HLEN)) {
		DPIP_DEBUGF(IP_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
			    ("ip4_input: bad lengths hlen %" U16_F " len %" U16_F
			     " data_len %" U16_F " pkt_len %" U32_F ", dropped\n",
			     iphdr_hlen, iphdr_len, rte_pktmbuf_data_len(p),
			     rte_pktmbuf_pkt_len(p)));
		/* free (drop) packet mbufs */
		rte_pktmbuf_free(p);
		IP_STATS_INC(ip.lenerr);
		IP_STATS_INC(ip.drop);
		return ERR_OK;
	}

	/* verify checksum, unless the device has */
	rx = dpip_rx_ip_cksum(p);
	if (rx == DPIP_RX_CKSUM_BAD ||
	    (rx == DPIP_RX_CKSUM_UNKNOWN &&
	     inet_chksum(iphdr, iphdr_hlen) != 0)) {

		DPIP_DEBUGF(IP_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
			    ("Checksum (0x%" X16_F
			     ") failed, IP packet dropped.\n",
			     inet_chksum(iphdr, iphdr_hlen)));
		rte_pktmbuf_free(p);
		IP_STATS_INC(ip.chkerr);
		IP_STATS_INC(ip.drop);
		return ERR_OK;
	}

	/* copy IP addresses to aligned ip_addr_t */
	ip_addr_set_ip4_u32(&ip_data.current_iphdr_dest, iphdr->dst_addr);
	ip_addr_set_ip4_u32(&ip_data.current_iphdr_src, iphdr->src_addr);

	/* match packet against an interface, i.e. is this packet for us? */
	if (ip4_addr_ismulticast(ip4_current_dest_addr(&ip_data))) {
		if ((netif_is_up(inp))
		    && (!ip4_addr_isany_val(*netif_ip4_addr(inp)))) {
			netif = inp;
		} else {
			netif = NULL;
		}
	} else {
		/* start trying with inp. if that's not acceptable, start walking the
		   list of configured netifs. */
		if (ip4_input_accept(inp, &ip_data)) {
			netif = inp;
		} else {
			netif = NULL;
			NETIF_FOREACH(netif) {
				if (netif == inp) {
					/* we checked that before already */
					continue;
				}
				if (ip4_input_accept(netif, &ip_data)) {
					break;
				}
			}
		}
	}

	if ((ip4_addr_isbroadcast_any(ip4_current_src_addr(&ip_data)))
	    || (ip4_addr_ismulticast(ip4_current_src_addr(&ip_data)))
	    || (ip4_addr_isloopback(ip4_current_src_addr(&ip_data)))) {
		/* packet source is not valid */
		DPIP_DEBUGF(IP_DEBUG | DPIP_DBG_TRACE |
			    DPIP_DBG_LEVEL_WARNING,
			    ("ip4_input: packet source is not valid.\n"));
		/* free (drop) packet mbufs */
		rte_pktmbuf_free(p);
		IP_STATS_INC(ip.drop);
		return ERR_OK;
	}

	/* packet not for us: forward (as is, fragments included) or drop */
	if (netif == NULL) {
		DPIP_DEBUGF(IP_DEBUG | DPIP_DBG_TRACE,
			    ("ip4_input: packet not for us.\n"));
		/* RFC 1812 5.3.4: not what came as a link-layer broadcast */
		if (ip_forwarding() && !ethernet_rx_broadcast &&
		    !ip4_addr_isbroadcast(ip4_current_dest_addr(&ip_data), inp) &&
		    !ip4_addr_ismulticast(ip4_current_dest_addr(&ip_data))) {
			ip4_forward(p, &ip_data);
		} else {
			IP_STATS_INC(ip.drop);
			rte_pktmbuf_free(p);
		}
		return ERR_OK;
	}
	/* fragments are reassembled before delivery */
	if ((IPH_OFFSET(iphdr) & RTE_BE16(DPIP_IP_OFFMASK | DPIP_IP_MF)) != 0) {
		p = ip4_reass(p);
		if (p == NULL)
			return ERR_OK;	/* stored, or dropped */
		iphdr = rte_pktmbuf_mtod(p, struct ip_hdr *);
		iphdr_hlen = IPH_HL_BYTES(iphdr);
	}

	/* send to upper layers */
	DPIP_DEBUGF(IP_DEBUG, ("ip4_input: \n"));
	DPIP_DEBUGF(IP_DEBUG,
		    ("ip4_input: data_len(p) %" U16_F " pkt_len(p) %" U16_F
		     "\n", rte_pktmbuf_data_len(p), rte_pktmbuf_pkt_len(p)));

	ip_data.current_netif = netif;
	ip_data.current_ip4_header = iphdr;
	ip_data.current_ip_header_tot_len = iphdr_hlen;

	ip_set_current_input(&ip_data);
	raw_status = raw_input(p, inp, IPH_PROTO(iphdr));
	if (raw_status == RAW_INPUT_EATEN)
		return ERR_OK;
	/* a callback that left the packet may have removed its netif: no
	   reply through that, nor a neighbor looked up on it */
	if (raw_status == RAW_INPUT_DELIVERED &&
	    (!netif_is_added(inp) || !netif_is_added(netif))) {
		rte_pktmbuf_free(p);
		return ERR_OK;
	}
	rte_pktmbuf_adj(p, iphdr_hlen);	/* Move to payload, no check necessary. */

	switch (IPH_PROTO(iphdr)) {
	case IP_PROTO_UDP:
		udp_input(p, inp, &ip_data);
		break;
	case IP_PROTO_TCP:
		tcp_input(p, inp, &ip_data);
		break;
	case IP_PROTO_ICMP:
		icmp_input(p, inp, &ip_data);
		break;
	default:
		if (raw_status != RAW_INPUT_DELIVERED) {
			rte_pktmbuf_prepend(p, (s16_t) iphdr_hlen);	/* Move to ip header, no check necessary. */
			icmp_dest_unreach(p, ICMP_DUR_PROTO);

			DPIP_DEBUGF(IP_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
				    ("Unsupported transport protocol %"
				     U16_F "\n",
				     (u16_t) IPH_PROTO(iphdr)));

			IP_STATS_INC(ip.proterr);
			IP_STATS_INC(ip.drop);
		}
		rte_pktmbuf_free(p);
		break;
	}

	return ERR_OK;
}

/**
 * Sends an IP packet on a network interface. This function constructs
 * the IP header and calculates the IP header checksum. If the source
 * IP address is NULL, the IP address of the outgoing network
 * interface is filled in as source address.
 * If the destination IP address is DPIP_IP_HDRINCL, p is assumed to already
 * include an IP header and p->payload points to it instead of the data.
 *
 * @param p the packet to send (p->payload points to the data, e.g. next
            protocol header; if dest == DPIP_IP_HDRINCL, p already includes an
            IP header and p->payload points to that IP header)
 * @param src the source IP address to send from (if src == IP4_ADDR_ANY, the
 *         IP  address of the netif used to send is used as source address)
 * @param dest the destination IP address to send the packet to
 * @param ttl the TTL value to be set in the IP header
 * @param tos the TOS value to be set in the IP header
 * @param proto the PROTOCOL to be set in the IP header
 * @param netif the netif on which to send this packet
 * @return ERR_OK if the packet was sent OK
 *         ERR_BUF if p doesn't have enough space for IP/LINK headers
 *         returns errors returned by netif->output
 */
err_t
ip4_output_if(struct rte_mbuf *p, const ip4_addr_t *src, const ip4_addr_t *dest,
	      u8_t ttl, u8_t tos, u8_t proto, struct netif *netif)
{
	const ip4_addr_t *src_used = src;
	if (dest != DPIP_IP_HDRINCL) {
		if (ip4_addr_isany(src)) {
			src_used = netif_ip4_addr(netif);
		}
	}

	return ip4_output_if_src(p, src_used, dest, ttl, tos, proto, netif);
}

/**
 * Same as ip_output_if() but 'src' address is not replaced by netif address
 * when it is 'any'.
 */
err_t
ip4_output_if_src(struct rte_mbuf *p, const ip4_addr_t *src,
		  const ip4_addr_t *dest, u8_t ttl, u8_t tos, u8_t proto,
		  struct netif *netif)
{
	struct ip_hdr *iphdr;
	ip4_addr_t dest_addr;
	int frag;

	DPIP_IP_CHECK_PBUF_REF_COUNT_FOR_TX(p);

	/* Should the IP header be generated or is it already included in p? */
	if (dest != DPIP_IP_HDRINCL) {
		/* generate IP header */
		if (rte_pktmbuf_prepend(p, IP_HLEN) == NULL) {
			DPIP_DEBUGF(IP_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
				    ("ip4_output: not enough room for IP header in mbuf\n"));

			IP_STATS_INC(ip.err);
			return ERR_BUF;
		}

		iphdr = rte_pktmbuf_mtod(p, struct ip_hdr *);
		DPIP_ASSERT("check that first mbuf can hold struct ip_hdr",
			    (rte_pktmbuf_data_len(p) >= sizeof(struct ip_hdr)));

		IPH_TTL_SET(iphdr, ttl);
		IPH_PROTO_SET(iphdr, proto);

		/* dest cannot be NULL here */
		iphdr->dst_addr = ip4_addr_get_u32(dest);

		IPH_VHL_SET(iphdr, 4, IP_HLEN / 4);
		IPH_TOS_SET(iphdr, tos);
		if (rte_pktmbuf_pkt_len(p) > 0xFFFF) {
			IP_STATS_INC(ip.lenerr);
			return ERR_VAL;	/* the total length is 16 bits */
		}
		IPH_LEN_SET(iphdr, rte_cpu_to_be_16(rte_pktmbuf_pkt_len(p)));
		IPH_OFFSET_SET(iphdr, 0);
		IPH_ID_SET(iphdr, (u16_t)DPIP_RAND());	/* unpredictable: RFC 6274 3.5 */

		if (src == NULL) {
			iphdr->src_addr = IPADDR_ANY;
		} else {
			/* src cannot be NULL here */
			iphdr->src_addr = ip4_addr_get_u32(src);
		}
		IPH_CHKSUM_SET(iphdr, 0);
		IF__NETIF_CHECKSUM_ENABLED(netif, NETIF_CHECKSUM_GEN_IP) {
			IPH_CHKSUM_SET(iphdr, inet_chksum(iphdr, IP_HLEN));
		}
	} else {
		/* IP header already included in p */
		if (rte_pktmbuf_data_len(p) < IP_HLEN) {
			DPIP_DEBUGF(IP_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
				    ("ip4_output: DPIP_IP_HDRINCL but mbuf is too short\n"));
			IP_STATS_INC(ip.err);
			return ERR_BUF;
		}
		iphdr = rte_pktmbuf_mtod(p, struct ip_hdr *);
		ip4_addr_set_u32(&dest_addr, iphdr->dst_addr);
		dest = &dest_addr;
	}

	IP_STATS_INC(ip.xmit);

	DPIP_DEBUGF(IP_DEBUG,
		    ("ip4_output_if: %c%c%" U16_F "\n", netif->name[0],
		     netif->name[1], (u16_t) netif->num));

	frag = netif->mtu && rte_pktmbuf_pkt_len(p) > netif->mtu;
	ip_tx_cksum_prepare(netif, p, IPH_HL_BYTES(iphdr), 0, frag);
	if (frag)
		return ip4_frag_output(netif, p, dest);
	DPIP_DEBUGF(IP_DEBUG, ("ip4_output_if: call netif->output()\n"));
	return netif->output(netif, p, dest);
}

/**
 * This function is called by the network interface device driver when
 * an IP packet is received. The function does the basic checks of the
 * IP header such as packet size being at least larger than the header
 * size etc. If the packet was not destined for us, the packet is
 * forwarded by ip4_forward. The header checksum is checked.
 *
 * Finally, the packet is sent to the upper layer protocol input function.
 *
 * @param p the received IP packet (p->payload points to IP header)
 * @param inp the netif on which this packet was received
 * @return ERR_OK if the packet was processed (could return ERR_* if it wasn't
 *         processed, but currently always returns ERR_OK)
 */
err_t ip4_input(struct rte_mbuf *p, struct netif *inp)
{
	err_t err = ip4_input_deliver(p, inp);

	ip_set_current_input(NULL);	/* valid inside callbacks only */
	return err;
}
