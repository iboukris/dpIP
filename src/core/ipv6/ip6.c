/**
 * @file
 *
 * IPv6 layer.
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

#include "dpip/netif.h"
#include "dpip/ip.h"
#include "dpip/ip6.h"
#include "dpip/ethernet.h"
#include "dpip/ip6_addr.h"
#include "dpip/icmp6.h"
#include "dpip/udp.h"
#include "dpip/raw.h"
#include "dpip/priv/tcp_priv.h"
#include "dpip/nd6.h"
#include "dpip/debug.h"
#include "dpip/stats.h"
#include "dpip/ip_frag.h"


/**
 * Finds the appropriate network interface for a given IPv6 address. It tries to select
 * a netif following a sequence of heuristics:
 * 1) if there is only 1 netif, return it
 * 2) if the destination is a zoned address, match its zone to a netif
 * 3) if the either the source or destination address is a scoped address,
 *    match the source address's zone (if set) or address (if not) to a netif
 * 4) tries to match the destination subnet to a configured address
 * 5) tries to find a router-announced route
 * 6) tries to match the (unscoped) source address to the netif
 * 7) returns the default netif, if configured
 *
 * Note that each of the two given addresses may or may not be properly zoned.
 *
 * @param src the source IPv6 address, if known
 * @param dest the destination IPv6 address for which to find the route
 * @return the netif on which to send to reach dest
 */
struct netif *ip6_route(const ip6_addr_t *src, const ip6_addr_t *dest)
{
	struct netif *netif;
	s8_t i;

	/* If single netif configuration, fast return. */
	if ((netif_list != NULL) && (netif_list->next == NULL)) {
		if (!netif_is_up(netif_list) || !netif_is_link_up(netif_list) ||
		    (ip6_addr_has_zone(dest)
		     && !ip6_addr_test_zone(dest, netif_list))) {
			return NULL;
		}
		return netif_list;
	}

	/* Special processing for zoned destination addresses. This includes link-
	 * local unicast addresses and interface/link-local multicast addresses. Use
	 * the zone to find a matching netif. If the address is not zoned, then there
	 * is technically no "wrong" netif to choose, and we leave routing to other
	 * rules; in most cases this should be the scoped-source rule below. */
	if (ip6_addr_has_zone(dest)) {
		/* Find a netif based on the zone. For custom mappings, one zone may map
		 * to multiple netifs, so find one that can actually send a packet. */
		NETIF_FOREACH(netif) {
			if (ip6_addr_test_zone(dest, netif) &&
			    netif_is_up(netif) && netif_is_link_up(netif)) {
				return netif;
			}
		}
		/* No matching netif found. Do no try to route to a different netif,
		 * as that would be a zone violation, resulting in any packets sent to
		 * that netif being dropped on output. */
		return NULL;
	}


	/* Special processing for scoped source and destination addresses. If we get
	 * here, the destination address does not have a zone, so either way we need
	 * to look at the source address, which may or may not have a zone. If it
	 * does, the zone is restrictive: there is (typically) only one matching
	 * netif for it, and we should avoid routing to any other netif as that would
	 * result in guaranteed zone violations. For scoped source addresses that do
	 * not have a zone, use (only) a netif that has that source address locally
	 * assigned. This case also applies to the loopback source address, which has
	 * an implied link-local scope. If only the destination address is scoped
	 * (but, again, not zoned), we still want to use only the source address to
	 * determine its zone because that's most likely what the user/application
	 * wants, regardless of whether the source address is scoped. Finally, some
	 * of this story also applies if scoping is disabled altogether. */
	if (ip6_addr_has_scope(dest, IP6_UNKNOWN) ||
	    ip6_addr_has_scope(src, IP6_UNICAST) ||

	    ip6_addr_isloopback(src)) {
		if (ip6_addr_has_zone(src)) {
			/* Find a netif matching the source zone (relatively cheap). */
			NETIF_FOREACH(netif) {
				if (netif_is_up(netif)
				    && netif_is_link_up(netif)
				    && ip6_addr_test_zone(src, netif)) {
					return netif;
				}
			}
		} else

		{
			/* Find a netif matching the source address (relatively expensive). */
			NETIF_FOREACH(netif) {
				if (!netif_is_up(netif)
				    || !netif_is_link_up(netif)) {
					continue;
				}
				for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
					if (ip6_addr_isvalid
					    (netif_ip6_addr_state(netif, i))
					    && ip6_addr_zoneless_eq(src,
								    netif_ip6_addr
								    (netif,
								     i))) {
						return netif;
					}
				}
			}
		}
		/* Again, do not use any other netif in this case, as that could result in
		 * zone boundary violations. */
		return NULL;
	}

	/* We come here only if neither source nor destination is scoped. */

	/* See if the destination subnet matches a configured address. In accordance
	 * with RFC 5942, dynamically configured addresses do not have an implied
	 * local subnet, and thus should be considered /128 assignments. However, as
	 * such, the destination address may still match a local address, and so we
	 * still need to check for exact matches here. By (dpIP) policy, statically
	 * configured addresses do always have an implied local /64 subnet. */
	NETIF_FOREACH(netif) {
		if (!netif_is_up(netif) || !netif_is_link_up(netif)) {
			continue;
		}
		for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
			if (ip6_addr_isvalid(netif_ip6_addr_state(netif, i)) &&
			    ip6_addr_net_eq(dest, netif_ip6_addr(netif, i)) &&
			    (netif_ip6_addr_isstatic(netif, i) ||
			     ip6_addr_nethost_eq(dest,
						 netif_ip6_addr(netif, i)))) {
				return netif;
			}
		}
	}

	/* Get the netif for a suitable router-announced route. */
	netif = nd6_find_route(dest);
	if (netif != NULL) {
		return netif;
	}

	/* Try with the netif that matches the source address. Given the earlier rule
	 * for scoped source addresses, this applies to unscoped addresses only. */
	if (!ip6_addr_isany(src)) {
		NETIF_FOREACH(netif) {
			if (!netif_is_up(netif) || !netif_is_link_up(netif)) {
				continue;
			}
			for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
				if (ip6_addr_isvalid
				    (netif_ip6_addr_state(netif, i))
				    && ip6_addr_eq(src,
						   netif_ip6_addr(netif, i))) {
					return netif;
				}
			}
		}
	}


	/* no matching netif found, use default netif, if up */
	if ((netif_default == NULL) || !netif_is_up(netif_default)
	    || !netif_is_link_up(netif_default)) {
		return NULL;
	}
	return netif_default;
}

/**
 * @ingroup ip6
 * Select the best IPv6 source address for a given destination IPv6 address.
 *
 * This implementation follows RFC 6724 Sec. 5 to the following extent:
 * - Rules 1, 2, 3: fully implemented
 * - Rules 4, 5, 5.5: not applicable
 * - Rule 6: not implemented
 * - Rule 7: not applicable
 * - Rule 8: limited to "prefer /64 subnet match over non-match"
 *
 * For Rule 2, we deliberately deviate from RFC 6724 Sec. 3.1 by considering
 * ULAs to be of smaller scope than global addresses, to avoid that a preferred
 * ULA is picked over a deprecated global address when given a global address
 * as destination, as that would likely result in broken two-way communication.
 *
 * As long as temporary addresses are not supported (as used in Rule 7), a
 * proper implementation of Rule 8 would obviate the need to implement Rule 6.
 *
 * @param netif the netif on which to send a packet
 * @param dest the destination we are trying to reach (possibly not properly
 *             zoned)
 * @return the most suitable source address to use, or NULL if no suitable
 *         source address is found
 */
const ip_addr_t *ip6_select_source_address(struct netif *netif,
					   const ip6_addr_t *dest)
{
	const ip_addr_t *best_addr;
	const ip6_addr_t *cand_addr;
	s8_t dest_scope, cand_scope;
	s8_t best_scope = IP6_MULTICAST_SCOPE_RESERVED;
	u8_t i, cand_pref, cand_bits;
	u8_t best_pref = 0;
	u8_t best_bits = 0;

	/* Start by determining the scope of the given destination address. These
	 * tests are hopefully (roughly) in order of likeliness to match. */
	if (ip6_addr_isglobal(dest)) {
		dest_scope = IP6_MULTICAST_SCOPE_GLOBAL;
	} else if (ip6_addr_islinklocal(dest) || ip6_addr_isloopback(dest)) {
		dest_scope = IP6_MULTICAST_SCOPE_LINK_LOCAL;
	} else if (ip6_addr_isuniquelocal(dest)) {
		dest_scope = IP6_MULTICAST_SCOPE_ORGANIZATION_LOCAL;
	} else if (ip6_addr_ismulticast(dest)) {
		dest_scope = ip6_addr_multicast_scope(dest);
	} else if (ip6_addr_issitelocal(dest)) {
		dest_scope = IP6_MULTICAST_SCOPE_SITE_LOCAL;
	} else {
		/* no match, consider scope global */
		dest_scope = IP6_MULTICAST_SCOPE_GLOBAL;
	}

	best_addr = NULL;

	for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
		/* Consider only valid (= preferred and deprecated) addresses. */
		if (!ip6_addr_isvalid(netif_ip6_addr_state(netif, i))) {
			continue;
		}
		/* Determine the scope of this candidate address. Same ordering idea. */
		cand_addr = netif_ip6_addr(netif, i);
		if (ip6_addr_isglobal(cand_addr)) {
			cand_scope = IP6_MULTICAST_SCOPE_GLOBAL;
		} else if (ip6_addr_islinklocal(cand_addr)) {
			cand_scope = IP6_MULTICAST_SCOPE_LINK_LOCAL;
		} else if (ip6_addr_isuniquelocal(cand_addr)) {
			cand_scope = IP6_MULTICAST_SCOPE_ORGANIZATION_LOCAL;
		} else if (ip6_addr_issitelocal(cand_addr)) {
			cand_scope = IP6_MULTICAST_SCOPE_SITE_LOCAL;
		} else {
			/* no match, treat as low-priority global scope */
			cand_scope = IP6_MULTICAST_SCOPE_RESERVEDF;
		}
		cand_pref =
		    ip6_addr_ispreferred(netif_ip6_addr_state(netif, i));
		/* @todo compute the actual common bits, for longest matching prefix. */
		/* We cannot count on the destination address having a proper zone
		 * assignment, so do not compare zones in this case. */
		cand_bits = ip6_addr_net_zoneless_eq(cand_addr, dest);	/* just 1 or 0 for now */
		if (cand_bits && ip6_addr_nethost_eq(cand_addr, dest)) {
			return netif_ip_addr6(netif, i);	/* Rule 1 */
		}
		if ((best_addr == NULL) ||	/* no alternative yet */
		    ((cand_scope < best_scope) && (cand_scope >= dest_scope)) || ((cand_scope > best_scope) && (best_scope < dest_scope)) ||	/* Rule 2 */
		    ((cand_scope == best_scope) && ((cand_pref > best_pref) ||	/* Rule 3 */
						    ((cand_pref == best_pref) && (cand_bits > best_bits))))) {	/* Rule 8 */
			/* We found a new "winning" candidate. */
			best_addr = netif_ip_addr6(netif, i);
			best_scope = cand_scope;
			best_pref = cand_pref;
			best_bits = cand_bits;
		}
	}

	return best_addr;	/* may be NULL */
}


/** Return true if the current input packet should be accepted on this netif */
static int ip6_input_accept(struct netif *netif, struct ip_data *ip_data_p)
{
	/* interface is up? */
	if (netif_is_up(netif)) {
		u8_t i;
		/* unicast to this interface address? address configured? */
		/* If custom scopes are used, the destination zone will be tested as
		 * part of the local-address comparison, but we need to test the source
		 * scope as well (e.g., is this interface on the same link?). */
		for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
			if (ip6_addr_isvalid(netif_ip6_addr_state(netif, i)) &&
			    ip6_addr_eq(ip6_current_dest_addr(ip_data_p),
					netif_ip6_addr(netif, i))
			    ) {
				/* accept on this netif */
				return 1;
			}
		}
	}
	return 0;
}

/* Forward a packet that is not for us.  Routers never fragment IPv6:
   a packet too big for the next hop gets ICMPv6 Packet Too Big.  The
   hop limit is decremented; p's data pointer is at the base header.
   Consumes p. */
static void ip6_forward(struct rte_mbuf *p, struct ip_data *ipd)
{
	struct dpip_ip6_hdr *ip6hdr = rte_pktmbuf_mtod(p, struct dpip_ip6_hdr *);
	const ip6_addr_t *dest = ip6_current_dest_addr(ipd);
	struct netif *netif;
	u16_t mtu;
	/* RFC 4443 2.4(e): no ICMPv6 error about an ICMPv6 error message */
	int quiet = IP6H_NEXTH(ip6hdr) == IP6_NEXTH_ICMP6 &&
		    rte_pktmbuf_data_len(p) > IP6_HLEN &&
		    rte_pktmbuf_mtod_offset(p, const u8_t *, IP6_HLEN)[0] < 128;

	if (ip6_addr_isany(dest) || ip6_addr_islinklocal(dest) ||
	    ip6_addr_isloopback(dest) ||
	    ip6_addr_islinklocal(ip6_current_src_addr(ipd)) ||
	    ip6_addr_isany(ip6_current_src_addr(ipd)) ||
	    ip6_addr_isloopback(ip6_current_src_addr(ipd)))
		goto drop;
	netif = ip6_route(IP6_ADDR_ANY6, dest);
	if (netif == NULL) {
		if (!quiet)
			icmp6_dest_unreach(p, ipd, ICMP6_DUR_NO_ROUTE);
		IP6_STATS_INC(ip6.rterr);
		goto drop;
	}
	if (IP6H_HOPLIM(ip6hdr) <= 1) {
		if (!quiet)
			icmp6_time_exceeded(p, ipd, ICMP6_TE_HL);
		goto drop;
	}
	mtu = netif_mtu6(netif) ? netif_mtu6(netif) : netif->mtu;
	if (mtu && rte_pktmbuf_pkt_len(p) > mtu) {
		if (!quiet)
			icmp6_packet_too_big(p, ipd, mtu);
		goto drop;
	}
	IP6H_HOPLIM_SET(ip6hdr, IP6H_HOPLIM(ip6hdr) - 1);
	/* a checksum the receiving device left undone; behind extension
	   headers it stays so */
	p->ol_flags &= ~RTE_MBUF_F_TX_L4_MASK;
	ip_forward_cksum_l4(p, IP6_HLEN, 1, IP6H_NEXTH(ip6hdr));
	ip_tx_cksum_prepare(netif, p, IP6_HLEN, 1, 0);
	IP6_STATS_INC(ip6.xmit);
	netif->output_ip6(netif, p, dest);
	rte_pktmbuf_free(p);
	return;
drop:
	IP6_STATS_INC(ip6.drop);
	rte_pktmbuf_free(p);
}

/* Walks the options of a Hop-by-Hop or Destination Options header of hlen
 * bytes at h.  None is implemented, so each acts by its type's top two
 * bits (RFC 8200 4.2).  Returns nonzero when the packet is to be dropped. */
static int ip6_options_drop(struct rte_mbuf *p, struct ip_data *ipd,
			    const u8_t *h, u16_t hlen)
{
	u16_t off = 2;

	while (off < hlen) {
		if (h[off] == IP6_PAD1_OPTION) {
			off++;
			continue;
		}
		/* a type with a length byte needs both inside */
		if (off + IP6_OPT_HLEN > hlen)
			break;
		switch (h[off] >> 6) {
		case 0:
			break;
		case 3:
			if (ip6_addr_ismulticast(ip6_current_dest_addr(ipd)))
				return 1;
			/* fall through */
		case 2:
			icmp6_param_problem(p, ipd, ICMP6_PP_OPTION, &h[off]);
			/* fall through */
		default:
			return 1;
		}
		off = (u16_t) (off + IP6_OPT_HLEN + h[off + 1]);
	}
	return 0;
}

static err_t ip6_input_deliver(struct rte_mbuf *p, struct netif *inp)
{
	struct dpip_ip6_hdr *ip6hdr;
	struct netif *netif;
	const u8_t *nexth;
	u16_t hlen, hlen_tot;	/* the current header length */
	raw_input_state_t raw_status;
	struct ip_data ip_data = { 0 };

	IP6_STATS_INC(ip6.recv);

	/* header length exceeds first mbuf length, or ip length exceeds total mbuf length?
	   Before any field is read: the header may not all be there. */
	ip6hdr = rte_pktmbuf_mtod(p, struct dpip_ip6_hdr *);
	if ((IP6_HLEN > rte_pktmbuf_data_len(p))
	    || (IP6H_PLEN(ip6hdr) > (rte_pktmbuf_pkt_len(p) - IP6_HLEN))) {
		if (IP6_HLEN > rte_pktmbuf_data_len(p)) {
			DPIP_DEBUGF(IP6_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
				    ("IPv6 header (len %" U16_F
				     ") does not fit in first mbuf (len %" U16_F
				     "), IP packet dropped.\n",
				     (u16_t) IP6_HLEN,
				     rte_pktmbuf_data_len(p)));
		} else {
			DPIP_DEBUGF(IP6_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
				    ("IPv6 (plen %" U16_F
				     ") is longer than mbuf (len %" U16_F
				     "), IP packet dropped.\n",
				     (u16_t) (IP6H_PLEN(ip6hdr) + IP6_HLEN),
				     rte_pktmbuf_pkt_len(p)));
		}
		/* free (drop) packet mbufs */
		rte_pktmbuf_free(p);
		IP6_STATS_INC(ip6.lenerr);
		IP6_STATS_INC(ip6.drop);
		return ERR_OK;
	}

	/* identify the IP header */
	if (IP6H_V(ip6hdr) != 6) {
		DPIP_DEBUGF(IP6_DEBUG | DPIP_DBG_LEVEL_WARNING,
			    ("IPv6 packet dropped due to bad version number %"
			     U32_F "\n", IP6H_V(ip6hdr)));
		rte_pktmbuf_free(p);
		IP6_STATS_INC(ip6.err);
		IP6_STATS_INC(ip6.drop);
		return ERR_OK;
	}

	/* Trim pbuf. This should have been done at the netif layer,
	 * but we'll do it anyway just to be sure that its done.
	 * pbuf_realloc() counts in 16 bits, which neither a payload near
	 * 64 KB with its header nor what trails one that long fits: such a
	 * packet is whole or it is dropped. */
	if (rte_pktmbuf_pkt_len(p) > (u32_t) IP6_HLEN + IP6H_PLEN(ip6hdr)) {
		if (rte_pktmbuf_pkt_len(p) > 0xFFFF) {
			rte_pktmbuf_free(p);
			IP6_STATS_INC(ip6.lenerr);
			IP6_STATS_INC(ip6.drop);
			return ERR_OK;
		}
		pbuf_realloc(p, (u16_t) (IP6_HLEN + IP6H_PLEN(ip6hdr)));
	}

	/* copy IP addresses to aligned ip6_addr_t */
	ip_addr_copy_from_ip6_packed(ip_data.current_iphdr_dest, IP6HDR_DEST(ip6hdr));
	ip_addr_copy_from_ip6_packed(ip_data.current_iphdr_src, IP6HDR_SRC(ip6hdr));

	/* Don't accept virtual IPv4 mapped IPv6 addresses.
	 * Don't accept multicast source addresses.
	 * The loopback address never appears outside a node (RFC 4291 2.5.3). */
	if (ip6_addr_isipv4mappedipv6(ip_2_ip6(&ip_data.current_iphdr_dest)) ||
	    ip6_addr_isipv4mappedipv6(ip_2_ip6(&ip_data.current_iphdr_src)) ||
	    ip6_addr_ismulticast(ip_2_ip6(&ip_data.current_iphdr_src)) ||
	    ip6_addr_isloopback(ip_2_ip6(&ip_data.current_iphdr_src)) ||
	    ip6_addr_isloopback(ip_2_ip6(&ip_data.current_iphdr_dest))) {
		/* free (drop) packet mbufs */
		rte_pktmbuf_free(p);
		IP6_STATS_INC(ip6.err);
		IP6_STATS_INC(ip6.drop);
		return ERR_OK;
	}

	/* Set the appropriate zone identifier on the addresses. */
	ip6_addr_assign_zone(ip_2_ip6(&ip_data.current_iphdr_dest), IP6_UNKNOWN,
			     inp);
	ip6_addr_assign_zone(ip_2_ip6(&ip_data.current_iphdr_src), IP6_UNICAST,
			     inp);

	/* current header pointer. */
	ip_data.current_ip6_header = ip6hdr;

	/* In netif, used in case we need to send ICMPv6 packets back. */
	ip_data.current_netif = inp;

	/* match packet against an interface, i.e. is this packet for us? */
	if (ip6_addr_ismulticast(ip6_current_dest_addr(&ip_data))) {
		/* Always joined to multicast if-local and link-local all-nodes group. */
		if (ip6_addr_isallnodes_iflocal(ip6_current_dest_addr(&ip_data))
		    ||
		    ip6_addr_isallnodes_linklocal(ip6_current_dest_addr
						  (&ip_data))) {
			netif = inp;
		} else
		    if (ip6_addr_issolicitednode
			(ip6_current_dest_addr(&ip_data))) {
			u8_t i;
			/* Filter solicited node packets when MLD is not enabled
			 * (for Neighbor discovery).  A tentative address's group
			 * is joined too: another node's DAD probe (RFC 4862 5.4.2). */
			netif = NULL;
			for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
				if ((ip6_addr_isvalid
				     (netif_ip6_addr_state(inp, i)) ||
				     ip6_addr_istentative
				     (netif_ip6_addr_state(inp, i)))
				    &&
				    ip6_addr_solicitednode_eq
				    (ip6_current_dest_addr(&ip_data),
				     netif_ip6_addr(inp, i))) {
					netif = inp;
					DPIP_DEBUGF(IP6_DEBUG,
						    ("ip6_input: solicited node packet accepted on interface %c%c\n",
						     netif->name[0],
						     netif->name[1]));
					break;
				}
			}
		} else {
			netif = NULL;
		}
	} else {
		/* start trying with inp. if that's not acceptable, start walking the
		   list of configured netifs. */
		if (ip6_input_accept(inp, &ip_data)) {
			netif = inp;
		} else {
			netif = NULL;
			/* Shortcut: stop looking for other interfaces if either the source or
			 * the destination has a scope constrained to this interface. Custom
			 * scopes may break the 1:1 link/interface mapping, however. */
			if (ip6_addr_islinklocal
			    (ip6_current_dest_addr(&ip_data))
			    ||
			    ip6_addr_islinklocal(ip6_current_src_addr
						 (&ip_data))) {
				goto netif_found;
			}

			NETIF_FOREACH(netif) {
				if (netif == inp) {
					/* we checked that before already */
					continue;
				}
				if (ip6_input_accept(netif, &ip_data)) {
					break;
				}
			}
		}
 netif_found:
		DPIP_DEBUGF(IP6_DEBUG,
			    ("ip6_input: packet accepted on interface %c%c\n",
			     netif ? netif->name[0] : 'X',
			     netif ? netif->name[1] : 'X'));
	}

	/* "::" packet source address? (used in duplicate address detection) */
	if (ip6_addr_isany(ip6_current_src_addr(&ip_data)) &&
	    (!ip6_addr_issolicitednode(ip6_current_dest_addr(&ip_data)))) {
		/* packet source is not valid */
		/* free (drop) packet mbufs */
		DPIP_DEBUGF(IP6_DEBUG,
			    ("ip6_input: packet with src ANY_ADDRESS dropped\n"));
		rte_pktmbuf_free(p);
		IP6_STATS_INC(ip6.drop);
		goto ip6_input_cleanup;
	}

	/* packet not for us: forward or drop */
	if (netif == NULL) {
		DPIP_DEBUGF(IP6_DEBUG | DPIP_DBG_TRACE,
			    ("ip6_input: packet not for us.\n"));
		if (ip_forwarding() && !ethernet_rx_broadcast &&
		    !ip6_addr_ismulticast(ip6_current_dest_addr(&ip_data))) {
			ip6_forward(p, &ip_data);
		} else {
			IP6_STATS_INC(ip6.drop);
			rte_pktmbuf_free(p);
		}
		goto ip6_input_cleanup;
	}

	/* current netif pointer. */
	ip_data.current_netif = netif;

	/* Save next header type. */
	nexth = &IP6H_NEXTH(ip6hdr);

	/* Init header length. */
	hlen = hlen_tot = IP6_HLEN;

	DPIP_DEBUGF(IP6_DEBUG, ("ip6_input: \n"));
	DPIP_DEBUGF(IP6_DEBUG,
		    ("ip6_input: p->len %" U16_F " p->tot_len %" U16_F "\n",
		     rte_pktmbuf_data_len(p), rte_pktmbuf_pkt_len(p)));

	/* Move to payload. */
	rte_pktmbuf_adj(p, IP6_HLEN);

	/* Process known option extension headers, if present. */
	while (*nexth != IP6_NEXTH_NONE) {
		switch (*nexth) {
		case IP6_NEXTH_HOPBYHOP:
		case IP6_NEXTH_DESTOPTS:
		case IP6_NEXTH_ROUTING:
			{
				/* all three start {next header, 8-octet units past the first 8} */
				u8_t *h = rte_pktmbuf_mtod(p, u8_t *);

				DPIP_DEBUGF(IP6_DEBUG,
					    ("ip6_input: packet with extension header %"
					     U16_F "\n", (u16_t) *nexth));
				/* its length is in the second byte, if there is one */
				hlen = rte_pktmbuf_data_len(p) < 8 ? 8 :
				    (u16_t) (8 * (1 + h[1]));
				if (hlen > rte_pktmbuf_data_len(p)) {
					DPIP_DEBUGF(IP6_DEBUG |
						    DPIP_DBG_LEVEL_SERIOUS,
						    ("IPv6 options header (hlen %"
						     U16_F
						     ") does not fit in first mbuf (len %"
						     U16_F
						     "), IPv6 packet dropped.\n",
						     hlen,
						     rte_pktmbuf_data_len(p)));
					goto lenerr;
				}
				if (*nexth != IP6_NEXTH_ROUTING) {
					if (ip6_options_drop(p, &ip_data, h, hlen))
						goto drop;
				} else if (IP6_ROUT_SEG_LEFT((struct ip6_rout_hdr *)h)) {
					/* no routing type is implemented (RFC 8200 4.4) */
					icmp6_param_problem(p, &ip_data, ICMP6_PP_FIELD,
							    &IP6_ROUT_TYPE((struct ip6_rout_hdr *)h));
					goto drop;
				}
				nexth = &h[0];
				hlen_tot = (u16_t) (hlen_tot + hlen);
				rte_pktmbuf_adj(p, hlen);
				break;
			}
		case IP6_NEXTH_FRAGMENT:
			{
				struct ip6_frag_hdr *frag_hdr;
				DPIP_DEBUGF(IP6_DEBUG,
					    ("ip6_input: packet with Fragment header\n"));

				frag_hdr =
				    rte_pktmbuf_mtod(p, struct ip6_frag_hdr *);
				ip_data.current_ip6_fragmented = 1;

				/* Get next header type. */
				nexth = &IP6_FRAG_NEXTH(frag_hdr);

				/* Fragment Header length. */
				hlen = 8;

				/* Make sure this header fits in current mbuf. */
				if (hlen > rte_pktmbuf_data_len(p)) {
					DPIP_DEBUGF(IP6_DEBUG |
						    DPIP_DBG_LEVEL_SERIOUS,
						    ("IPv6 options header (hlen %"
						     U16_F
						     ") does not fit in first mbuf (len %"
						     U16_F
						     "), IPv6 packet dropped.\n",
						     hlen,
						     rte_pktmbuf_data_len(p)));
					/* free (drop) packet mbufs */
					rte_pktmbuf_free(p);
					goto ip6_input_cleanup;
				}

				hlen_tot = (u16_t) (hlen_tot + hlen);

				/* check payload length is multiple of 8 octets when mbit is set */
				if (IP6_FRAG_MBIT(frag_hdr)
				    && (IP6H_PLEN(ip6hdr) & 0x7)) {
					/* ipv6 payload length is not multiple of 8 octets */
					icmp6_param_problem(p, &ip_data,
							    ICMP6_PP_FIELD,
							    DPIP_PACKED_CAST
							    (const void *,
							     &ip6hdr->payload_len));
					DPIP_DEBUGF(IP6_DEBUG,
						    ("ip6_input: packet with invalid payload length dropped\n"));
					rte_pktmbuf_free(p);
					IP6_STATS_INC(ip6.drop);
					goto ip6_input_cleanup;
				}

				/* Offset == 0 and more_fragments == 0? */
				if ((frag_hdr->_fragment_offset &
				     RTE_BE16(IP6_FRAG_OFFSET_MASK |
					      IP6_FRAG_MORE_FLAG)) == 0) {
					/* This is a 1-fragment packet. Skip this header and continue. */
					rte_pktmbuf_adj(p, hlen);
					break;
				}
				/* Reassemble.  Only a fragment header directly
				   after the base header is supported (as in
				   DPDK); anything else is dropped. */
				if (hlen_tot - hlen != IP6_HLEN) {
					rte_pktmbuf_free(p);
					IP6_STATS_INC(ip6.opterr);
					IP6_STATS_INC(ip6.drop);
					goto ip6_input_cleanup;
				}
				rte_pktmbuf_prepend(p, IP6_HLEN);
				p = ip6_reass(p);
				if (p == NULL)
					goto ip6_input_cleanup;	/* stored, or dropped */
				/* restart on the reassembled datagram: fragment
				   header gone, next header patched into the base */
				ip6hdr = rte_pktmbuf_mtod(p, struct dpip_ip6_hdr *);
				ip_data.current_ip6_header = ip6hdr;
				nexth = &IP6H_NEXTH(ip6hdr);
				hlen = hlen_tot = IP6_HLEN;
				rte_pktmbuf_adj(p, IP6_HLEN);
				continue;
			}
		default:
			goto options_done;
		}

		if (*nexth == IP6_NEXTH_HOPBYHOP) {
			/* Hop-by-Hop header comes only as a first option */
			icmp6_param_problem(p, &ip_data, ICMP6_PP_HEADER,
					    nexth);
			DPIP_DEBUGF(IP6_DEBUG,
				    ("ip6_input: packet with Hop-by-Hop options header dropped (only valid as a first option)\n"));
			rte_pktmbuf_free(p);
			IP6_STATS_INC(ip6.drop);
			goto ip6_input_cleanup;
		}
	}

 options_done:

	/* send to upper layers */
	ip_data.current_ip_header_tot_len = hlen_tot;

	/* p points to IPv6 header again for raw_input. */
	rte_pktmbuf_prepend(p, hlen_tot);
	/* raw input did not eat the packet? */
	ip_set_current_input(&ip_data);
	raw_status = raw_input(p, inp, *nexth);
	/* a callback that left the packet may have removed its netif: no
	   reply through that, nor a neighbor looked up on it */
	if (raw_status == RAW_INPUT_DELIVERED &&
	    (!netif_is_added(inp) || !netif_is_added(netif))) {
		rte_pktmbuf_free(p);
		goto ip6_input_cleanup;
	}
	if (raw_status != RAW_INPUT_EATEN) {
		/* Point to payload (past every extension header). */
		rte_pktmbuf_adj(p, hlen_tot);
		switch (*nexth) {
		case IP6_NEXTH_NONE:
			rte_pktmbuf_free(p);
		break;
	case IP6_NEXTH_UDP:
		udp_input(p, inp, &ip_data);
		break;
	case IP6_NEXTH_TCP:
		tcp_input(p, inp, &ip_data);
		break;
	case IP6_NEXTH_ICMP6:
			icmp6_input(p, inp, &ip_data);
			break;
		default:
			if (raw_status == RAW_INPUT_DELIVERED) {
				/* @todo: ipv6 mib in-delivers? */
			} else
			{
				/* p points to IPv6 header again for raw_input. */
				rte_pktmbuf_prepend(p, hlen_tot);
				icmp6_param_problem(p, &ip_data,
						    ICMP6_PP_HEADER, nexth);
				DPIP_DEBUGF(IP6_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
					    ("ip6_input: Unsupported transport protocol %"
					     U16_F "\n",
					     (u16_t) IP6H_NEXTH(ip6hdr)));
				IP6_STATS_INC(ip6.proterr);
				IP6_STATS_INC(ip6.drop);
			}
			rte_pktmbuf_free(p);
			break;
		}
	}

 ip6_input_cleanup:

	return ERR_OK;
 lenerr:
	IP6_STATS_INC(ip6.lenerr);
 drop:
	rte_pktmbuf_free(p);
	IP6_STATS_INC(ip6.drop);
	return ERR_OK;
}

/**
 * Sends an IPv6 packet on a network interface. This function constructs
 * the IPv6 header. If the source IPv6 address is NULL, the IPv6 "ANY" address is
 * used as source (usually during network startup). If the source IPv6 address it
 * IP6_ADDR_ANY, the most appropriate IPv6 address of the outgoing network
 * interface is filled in as source address. If the destination IPv6 address is
 * DPIP_IP_HDRINCL, p is assumed to already include an IPv6 header and
 * p->payload points to it instead of the data.
 *
 * @param p the packet to send (p->payload points to the data, e.g. next
            protocol header; if dest == DPIP_IP_HDRINCL, p already includes an
            IPv6 header and p->payload points to that IPv6 header)
 * @param src the source IPv6 address to send from (if src == IP6_ADDR_ANY, an
 *         IP address of the netif is selected and used as source address.
 *         if src == NULL, IP6_ADDR_ANY is used as source) (src is possibly not
 *         properly zoned)
 * @param dest the destination IPv6 address to send the packet to (possibly not
 *             properly zoned)
 * @param hl the Hop Limit value to be set in the IPv6 header
 * @param tc the Traffic Class value to be set in the IPv6 header
 * @param nexth the Next Header to be set in the IPv6 header
 * @param netif the netif on which to send this packet
 * @return ERR_OK if the packet was sent OK
 *         ERR_BUF if p doesn't have enough space for IPv6/LINK headers
 *         returns errors returned by netif->output_ip6
 */
err_t
ip6_output_if(struct rte_mbuf *p, const ip6_addr_t *src, const ip6_addr_t *dest,
	      u8_t hl, u8_t tc, u8_t nexth, struct netif *netif)
{
	const ip6_addr_t *src_used = src;
	if (dest != DPIP_IP_HDRINCL) {
		if (src != NULL && ip6_addr_isany(src)) {
			src_used =
			    ip_2_ip6(ip6_select_source_address(netif, dest));
			if ((src_used == NULL) || ip6_addr_isany(src_used)) {
				/* No appropriate source address was found for this packet. */
				DPIP_DEBUGF(IP6_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
					    ("ip6_output: No suitable source address for packet.\n"));
				IP6_STATS_INC(ip6.rterr);
				return ERR_RTE;
			}
		}
	}
	return ip6_output_if_src(p, src_used, dest, hl, tc, nexth, netif);
}

/**
 * Same as ip6_output_if() but 'src' address is not replaced by netif address
 * when it is 'any'.
 */
err_t
ip6_output_if_src(struct rte_mbuf *p, const ip6_addr_t *src,
		  const ip6_addr_t *dest, u8_t hl, u8_t tc, u8_t nexth,
		  struct netif *netif)
{
	struct dpip_ip6_hdr *ip6hdr;
	ip6_addr_t dest_addr;

	DPIP_IP_CHECK_PBUF_REF_COUNT_FOR_TX(p);

	/* Should the IPv6 header be generated or is it already included in p? */
	if (dest != DPIP_IP_HDRINCL) {
		/* If the destination address is scoped but lacks a zone, add a zone now,
		 * based on the outgoing interface. The lower layers (e.g., nd6) absolutely
		 * require addresses to be properly zoned for correctness. In some cases,
		 * earlier attempts will have been made to add a zone to the destination,
		 * but this function is the only one that is called in all (other) cases,
		 * so we must do this here. */
		if (ip6_addr_lacks_zone(dest, IP6_UNKNOWN)) {
			ip6_addr_copy(dest_addr, *dest);
			ip6_addr_assign_zone(&dest_addr, IP6_UNKNOWN, netif);
			dest = &dest_addr;
		}


		/* generate IPv6 header */
		if (rte_pktmbuf_prepend(p, IP6_HLEN) == NULL) {
			DPIP_DEBUGF(IP6_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
				    ("ip6_output: not enough room for IPv6 header in mbuf\n"));
			IP6_STATS_INC(ip6.err);
			return ERR_BUF;
		}

		ip6hdr = rte_pktmbuf_mtod(p, struct dpip_ip6_hdr *);
		DPIP_ASSERT
		    ("check that first mbuf can hold struct dpip_ip6_hdr",
		     (rte_pktmbuf_data_len(p) >= sizeof(struct dpip_ip6_hdr)));

		IP6H_HOPLIM_SET(ip6hdr, hl);
		IP6H_NEXTH_SET(ip6hdr, nexth);

		/* dest cannot be NULL here */
		ip6_addr_copy_to_packed(IP6HDR_DEST(ip6hdr), *dest);

		IP6H_VTCFL_SET(ip6hdr, 6, tc, 0);
		if (rte_pktmbuf_pkt_len(p) - IP6_HLEN > 0xFFFF) {
			IP6_STATS_INC(ip6.lenerr);
			return ERR_VAL;	/* the payload length is 16 bits */
		}
		IP6H_PLEN_SET(ip6hdr,
			      (u16_t) (rte_pktmbuf_pkt_len(p) - IP6_HLEN));

		if (src == NULL) {
			src = IP6_ADDR_ANY6;
		}
		/* src cannot be NULL here */
		ip6_addr_copy_to_packed(IP6HDR_SRC(ip6hdr), *src);

	} else {
		/* IP header already included in p */
		ip6hdr = rte_pktmbuf_mtod(p, struct dpip_ip6_hdr *);
		ip6_addr_copy_from_packed(dest_addr, IP6HDR_DEST(ip6hdr));
		ip6_addr_assign_zone(&dest_addr, IP6_UNKNOWN, netif);
		dest = &dest_addr;
	}

	/* RFC 4291 2.5.2: never a destination */
	if (ip6_addr_isany(dest)) {
		IP6_STATS_INC(ip6.rterr);
		return ERR_RTE;
	}
	IP6_STATS_INC(ip6.xmit);

	DPIP_DEBUGF(IP6_DEBUG,
		    ("ip6_output_if: %c%c%" U16_F "\n", netif->name[0],
		     netif->name[1], (u16_t) netif->num));


	if (netif->mtu) {
		u16_t mtu = nd6_get_destination_mtu(dest, netif);
		int frag = rte_pktmbuf_pkt_len(p) > mtu;

		ip_tx_cksum_prepare(netif, p, IP6_HLEN, 1, frag);
		if (frag)
			return ip6_frag_output(netif, p, dest, mtu);
	} else {
		ip_tx_cksum_prepare(netif, p, IP6_HLEN, 1, 0);
	}
	DPIP_DEBUGF(IP6_DEBUG, ("netif->output_ip6()\n"));
	return netif->output_ip6(netif, p, dest);
}

/**
 * This function is called by the network interface device driver when
 * an IPv6 packet is received. The function does the basic checks of the
 * IP header such as packet size being at least larger than the header
 * size etc. If the packet was not destined for us, the packet is
 * forwarded (using ip6_forward).
 *
 * Finally, the packet is sent to the upper layer protocol input function.
 *
 * @param p the received IPv6 packet (p->payload points to IPv6 header)
 * @param inp the netif on which this packet was received
 * @return ERR_OK if the packet was processed (could return ERR_* if it wasn't
 *         processed, but currently always returns ERR_OK)
 */
err_t ip6_input(struct rte_mbuf *p, struct netif *inp)
{
	err_t err = ip6_input_deliver(p, inp);

	ip_set_current_input(NULL);	/* valid inside callbacks only */
	return err;
}
