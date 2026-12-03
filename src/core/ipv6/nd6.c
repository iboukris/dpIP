/**
 * @file
 *
 * Neighbor discovery and stateless address autoconfiguration for IPv6.
 * Aims to be compliant with RFC 4861 (Neighbor discovery) and RFC 4862
 * (Address autoconfiguration).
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

#include "dpip/nd6.h"
#include "dpip/priv/nd6_priv.h"
#include "dpip/prot/nd6.h"
#include "dpip/prot/icmp6.h"
#include "dpip/pbuf.h"
#include "dpip/memp.h"
#include "dpip/ip6.h"
#include "dpip/ip6_addr.h"
#include "dpip/inet_chksum.h"
#include "dpip/netif.h"
#include "dpip/icmp6.h"
#include "dpip/ip.h"
#include "dpip/stats.h"
#include "dpip/ethernet.h"

#include <string.h>

#if DPIP_IPV6_DUP_DETECT_ATTEMPTS > IP6_ADDR_TENTATIVE_COUNT_MASK
#error DPIP_IPV6_DUP_DETECT_ATTEMPTS > IP6_ADDR_TENTATIVE_COUNT_MASK
#endif
/* indexes are s8_t, and a destination's is kept in the per-pcb hint */
#if DPIP_ND6_NUM_NEIGHBORS > 127 || DPIP_ND6_NUM_DESTINATIONS > NETIF_ADDR_IDX_MAX
#error DPIP_ND6_NUM_NEIGHBORS or DPIP_ND6_NUM_DESTINATIONS > NETIF_ADDR_IDX_MAX
#endif

/* Router tables. */
__thread struct nd6_neighbor_cache_entry neighbor_cache[DPIP_ND6_NUM_NEIGHBORS];
static __thread struct nd6_destination_cache_entry destination_cache[DPIP_ND6_NUM_DESTINATIONS];
static __thread struct nd6_prefix_list_entry prefix_list[DPIP_ND6_NUM_PREFIXES];
static __thread struct nd6_router_list_entry default_router_list[DPIP_ND6_NUM_ROUTERS];

/* Default value, can be updated by a RA message. */
static __thread u32_t reachable_time = DPIP_ND6_REACHABLE_TIME;
/* the most a router may advertise, ms (RFC 4861 6.2.1 AdvReachableTime) */
#define ND6_MAX_REACHABLE_TIME 3600000

static __thread u8_t nd6_queue_size = 0;

/* Index for cache entries. */
static __thread netif_addr_idx_t nd6_cached_destination_index;

static __thread u8_t nd6_tmr_rs_reduction;

/* The RA options parsed: a longer one is read only as far as these go */
union ra_options {
	struct lladdr_option lladdr;
	struct mtu_option mtu;
	struct prefix_option prefix;
};

/* Forward declarations. */
static s8_t nd6_find_neighbor_cache_entry(const ip6_addr_t * ip6addr,
					  const struct netif *netif);
static s8_t nd6_new_neighbor_cache_entry(void);
static void nd6_free_neighbor_cache_entry(s8_t i);
static s16_t nd6_find_destination_cache_entry(const ip6_addr_t * ip6addr,
					      const struct netif *netif);
static s16_t nd6_new_destination_cache_entry(void);
static void nd6_clear_destinations_via(const struct nd6_neighbor_cache_entry *nbr);
static void nd6_router_gone(struct nd6_neighbor_cache_entry *nbr);
static int nd6_is_prefix_in_netif(const ip6_addr_t * ip6addr,
				  struct netif *netif);
static s8_t nd6_select_router(struct netif *netif);
static s8_t nd6_get_router(const ip6_addr_t * router_addr, struct netif *netif);
static s8_t nd6_new_router(const ip6_addr_t * router_addr, struct netif *netif);
static s8_t nd6_get_onlink_prefix(const ip6_addr_t * prefix,
				  struct netif *netif);
static s8_t nd6_new_onlink_prefix(const ip6_addr_t * prefix,
				  struct netif *netif);
static s8_t nd6_get_next_hop_entry(const ip6_addr_t * ip6addr,
				   struct netif *netif);
static err_t nd6_queue_packet(s8_t neighbor_index, struct rte_mbuf *q);

#define ND6_SEND_FLAG_MULTICAST_DEST 0x01
#define ND6_SEND_FLAG_ALLNODES_DEST 0x02
#define ND6_SEND_FLAG_ANY_SRC 0x04
static void nd6_send_ns(struct netif *netif, const ip6_addr_t * target_addr,
			u8_t flags);
static void nd6_send_na(struct netif *netif, struct ip_data *ip_data_p,
			const ip6_addr_t * target_addr, u8_t flags);
static err_t nd6_send_rs(struct netif *netif);

static void nd6_free_q(struct nd6_q_entry *q);
static void nd6_send_q(s8_t i);

/**
 * A local address has been determined to be a duplicate. Take the appropriate
 * action(s) on the address and the interface as a whole.
 *
 * @param netif the netif that owns the address
 * @param addr_idx the index of the address detected to be a duplicate
 */
static void nd6_duplicate_addr_detected(struct netif *netif, s8_t addr_idx)
{

	/* Mark the address as duplicate, but leave its lifetimes alone. If this was
	 * a manually assigned address, it will remain in existence as duplicate, and
	 * as such be unusable for any practical purposes until manual intervention.
	 * If this was an autogenerated address, the address will follow normal
	 * expiration rules, and thus disappear once its valid lifetime expires. */
	netif_ip6_addr_set_state(netif, addr_idx, IP6_ADDR_DUPLICATED);

	/* If the affected address was the link-local address that we use to generate
	 * all other addresses, then we should not continue to use those derived
	 * addresses either, so mark them as duplicate as well. For autoconfig-only
	 * setups, this will make the interface effectively unusable, approaching the
	 * intention of RFC 4862 Sec. 5.4.5. @todo implement the full requirements */
	if (addr_idx == 0) {
		s8_t i;
		for (i = 1; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
			if (!ip6_addr_isinvalid(netif_ip6_addr_state(netif, i))
			    && !netif_ip6_addr_isstatic(netif, i)) {
				netif_ip6_addr_set_state(netif, i,
							 IP6_ADDR_DUPLICATED);
			}
		}
	}
}

/**
 * We received a router advertisement that contains a prefix with the
 * autoconfiguration flag set. Add or update an associated autogenerated
 * address.
 *
 * @param netif the netif on which the router advertisement arrived
 * @param prefix_opt a pointer to the prefix option data
 * @param prefix_addr an aligned copy of the prefix address
 */
static void
nd6_process_autoconfig_prefix(struct netif *netif,
			      const struct prefix_option *prefix_opt,
			      const ip6_addr_t *prefix_addr)
{
	ip6_addr_t ip6addr;
	u32_t valid_life, pref_life;
	u8_t addr_state;
	s8_t i, free_idx;

	/* The caller already checks RFC 4862 Sec. 5.5.3 points (a) and (b). We do
	 * the rest, starting with checks for (c) and (d) here. */
	valid_life = rte_cpu_to_be_32(prefix_opt->valid_lifetime);
	pref_life = rte_cpu_to_be_32(prefix_opt->preferred_lifetime);
	if (pref_life > valid_life || prefix_opt->prefix_length != 64) {
		return;		/* silently ignore this prefix for autoconfiguration purposes */
	}

	/* If an autogenerated address already exists for this prefix, update its
	 * lifetimes. An address is considered autogenerated if 1) it is not static
	 * (i.e., manually assigned), and 2) there is an advertised autoconfiguration
	 * prefix for it (the one we are processing here). This does not necessarily
	 * exclude the possibility that the address was actually assigned by, say,
	 * DHCPv6. If that distinction becomes important in the future, more state
	 * must be kept. As explained elsewhere we also update lifetimes of tentative
	 * and duplicate addresses. Skip address slot 0 (the link-local address). */
	for (i = 1; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
		addr_state = netif_ip6_addr_state(netif, i);
		if (!ip6_addr_isinvalid(addr_state)
		    && !netif_ip6_addr_isstatic(netif, i)
		    && ip6_addr_net_eq(prefix_addr, netif_ip6_addr(netif, i))) {
			/* Update the valid lifetime, as per RFC 4862 Sec. 5.5.3 point (e).
			 * The valid lifetime will never drop to zero as a result of this. */
			u32_t remaining_life =
			    netif_ip6_addr_valid_life(netif, i);
			if (valid_life > ND6_2HRS
			    || valid_life > remaining_life) {
				netif_ip6_addr_set_valid_life(netif, i,
							      valid_life);
			} else if (remaining_life > ND6_2HRS) {
				netif_ip6_addr_set_valid_life(netif, i,
							      ND6_2HRS);
			}
			DPIP_ASSERT("bad valid lifetime",
				    !netif_ip6_addr_isstatic(netif, i));
			/* Update the preferred lifetime. No bounds checks are needed here. In
			 * rare cases the advertisement may un-deprecate the address, though.
			 * Deprecation is left to the timer code where it is handled anyway. */
			if (pref_life > 0 && addr_state == IP6_ADDR_DEPRECATED) {
				netif_ip6_addr_set_state(netif, i,
							 IP6_ADDR_PREFERRED);
			}
			netif_ip6_addr_set_pref_life(netif, i, pref_life);
			return;	/* there should be at most one matching address */
		}
	}

	/* No autogenerated address exists for this prefix yet. See if we can add a
	 * new one. However, if IPv6 autoconfiguration is administratively disabled,
	 * do not generate new addresses, but do keep updating lifetimes for existing
	 * addresses. Also, when adding new addresses, we must protect explicitly
	 * against a valid lifetime of zero, because again, we use that as a special
	 * value. The generated address would otherwise expire immediately anyway.
	 * Finally, the original link-local address must be usable at all. We start
	 * creating addresses even if the link-local address is still in tentative
	 * state though, and deal with the fallout of that upon DAD collision. */
	addr_state = netif_ip6_addr_state(netif, 0);
	if (!netif->ip6_autoconfig_enabled || valid_life == IP6_ADDR_LIFE_STATIC
	    || ip6_addr_isinvalid(addr_state)
	    || ip6_addr_isduplicated(addr_state)) {
		return;
	}

	/* Construct the new address that we intend to use, and then see if that
	 * address really does not exist. It might have been added manually, after
	 * all. As a side effect, find a free slot. Note that we cannot use
	 * netif_add_ip6_address() here, as it would return ERR_OK if the address
	 * already did exist, resulting in that address being given lifetimes. */
	IP6_ADDR(&ip6addr, prefix_addr->addr[0], prefix_addr->addr[1],
		 netif_ip6_addr(netif, 0)->addr[2], netif_ip6_addr(netif,
								   0)->addr[3]);
	ip6_addr_assign_zone(&ip6addr, IP6_UNICAST, netif);

	free_idx = 0;
	for (i = 1; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
		if (!ip6_addr_isinvalid(netif_ip6_addr_state(netif, i))) {
			if (ip6_addr_eq(&ip6addr, netif_ip6_addr(netif, i))) {
				return;	/* formed address already exists */
			}
		} else if (free_idx == 0) {
			free_idx = i;
		}
	}
	if (free_idx == 0) {
		return;		/* no address slots available, try again on next advertisement */
	}

	/* Assign the new address to the interface. */
	ip_addr_copy_from_ip6(netif->ip6_addr[free_idx], ip6addr);
	netif_ip6_addr_set_valid_life(netif, free_idx, valid_life);
	netif_ip6_addr_set_pref_life(netif, free_idx, pref_life);
	netif_ip6_addr_set_state(netif, free_idx, IP6_ADDR_TENTATIVE);
}

/**
 * Find a link-layer address option in an ND message
 *
 * @param p the nd packet, p->payload pointing to the icmpv6 header
 * @param off offset of the options
 * @param type the option type wanted
 * @param bad set if an option has length zero or overruns the message
 *            (RFC 4861 7.1: the message is discarded)
 * @return the first option of the type, or NULL: options come in any order
 */
void nd6_init(void)
{
	reachable_time = DPIP_ND6_REACHABLE_TIME;
}

static const struct lladdr_option *
nd6_lladdr_opt(const struct rte_mbuf *p, u16_t off, u8_t type, u8_t *bad)
{
	const u8_t *o = rte_pktmbuf_mtod(p, const u8_t *);
	const struct lladdr_option *found = NULL;
	u16_t len = rte_pktmbuf_data_len(p);

	for (*bad = 0; off < len; off += o[off + 1] << 3) {
		if (len - off < 2 || o[off + 1] == 0 ||
		    (o[off + 1] << 3) > len - off) {
			*bad = 1;
			return NULL;
		}
		if (o[off] == type && found == NULL) {
			found = (const struct lladdr_option *)(o + off);
			/* nobody's is a group address or zero (as ARP's
			   sender, RFC 1812 3.3.2) */
			if (!rte_is_valid_assigned_ether_addr
			    ((const struct rte_ether_addr *)found->addr)) {
				*bad = 1;
				return NULL;
			}
		}
	}
	return found;
}

/**
 * Process an incoming neighbor discovery message
 *
 * @param p the nd packet, p->payload pointing to the icmpv6 header
 * @param inp the netif on which this packet was received
 */
void nd6_input(struct rte_mbuf *p, struct ip_data *ip_data_p, struct netif *inp)
{
	u8_t msg_type, bad;
	s8_t i;
	s16_t dest_idx;

	ND6_STATS_INC(nd6.recv);

	/* a netif taken down gets no input (ip6_input): it claims no address
	   and learns no neighbor or router, as with ARP */
	msg_type = *(rte_pktmbuf_mtod(p, u8_t *));
	switch (msg_type) {
	case ICMP6_TYPE_NA:	/* Neighbor Advertisement. */
		{
			struct na_header *na_hdr;
			const struct lladdr_option *lladdr_opt;
			struct nd6_neighbor_cache_entry *nc;
			ip6_addr_t target_address;
			int moved;

			/* Check that na header fits in packet. */
			if (rte_pktmbuf_data_len(p) <
			    (sizeof(struct na_header))) {
				/* @todo debug message */
				rte_pktmbuf_free(p);
				ND6_STATS_INC(nd6.lenerr);
				ND6_STATS_INC(nd6.drop);
				return;
			}

			na_hdr = rte_pktmbuf_mtod(p, struct na_header *);

			/* Create an aligned, zoned copy of the target address. */
			ip6_addr_copy_from_packed(target_address,
						  na_hdr->target_address);
			ip6_addr_assign_zone(&target_address, IP6_UNICAST, inp);

			lladdr_opt = nd6_lladdr_opt(p, sizeof(struct na_header),
						    ND6_OPTION_TYPE_TARGET_LLADDR,
						    &bad);

			/* Check a subset of the other RFC 4861 Sec. 7.1.2 requirements. */
			if (IP6H_HOPLIM(ip6_current_header(ip_data_p)) !=
			    ND6_HOPLIM || na_hdr->code != 0 || bad
			    || ip6_addr_ismulticast(&target_address)
			    || ((na_hdr->flags & ND6_FLAG_SOLICITED) &&
				ip6_addr_ismulticast(ip6_current_dest_addr(ip_data_p)))) {
				rte_pktmbuf_free(p);
				ND6_STATS_INC(nd6.proterr);
				ND6_STATS_INC(nd6.drop);
				return;
			}

			/* Our own address as the target, announced to all nodes:
			   for a tentative one it answers DAD, the address is a
			   duplicate.  One already in use stays (RFC 4862 5.4.4
			   leaves it open; a single forged NA must not take it
			   away). */
			if (ip6_addr_ismulticast
			    (ip6_current_dest_addr(ip_data_p))) {
				for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
					if (!ip6_addr_isinvalid
					    (netif_ip6_addr_state(inp, i))
					    &&
					    !ip6_addr_isduplicated
					    (netif_ip6_addr_state(inp, i))
					    && ip6_addr_eq(&target_address,
							   netif_ip6_addr(inp,
									  i))) {
						if (ip6_addr_istentative
						    (netif_ip6_addr_state(inp, i)))
							nd6_duplicate_addr_detected(inp, i);
						rte_pktmbuf_free(p);
						return;
					}
				}
			}

			/* RFC 4861 7.2.5 from here.  A target we hold no entry
			   for is of no interest. */
			i = nd6_find_neighbor_cache_entry(&target_address, inp);
			if (i < 0) {
				rte_pktmbuf_free(p);
				return;
			}
			nc = &neighbor_cache[i];
			moved = lladdr_opt != NULL &&
			    memcmp(nc->lladdr, lladdr_opt->addr,
				   inp->hwaddr_len) != 0;

			if (nc->state == ND6_INCOMPLETE) {
				/* the address is what we wait for, Override or not */
				if (lladdr_opt == NULL) {
					rte_pktmbuf_free(p);
					ND6_STATS_INC(nd6.lenerr);
					ND6_STATS_INC(nd6.drop);
					return;
				}
				moved = 1;
			} else if (moved && !(na_hdr->flags & ND6_FLAG_OVERRIDE)) {
				/* another address that is not to replace ours:
				   doubt about the one in use, nothing more */
				if (nc->state == ND6_REACHABLE)
					nc->state = ND6_STALE;
				break;
			}
			if (moved) {
				memcpy(nc->lladdr, lladdr_opt->addr,
				       inp->hwaddr_len);
				nc->state = ND6_STALE;
			}
			/* only an answer to a solicitation shows the path works */
			if (na_hdr->flags & ND6_FLAG_SOLICITED) {
				nc->state = ND6_REACHABLE;
				nc->counter.reachable_time = reachable_time;
			}
			/* isrouter says "on the default router list", so the
			   flag is followed one way only: a router turned host */
			if (nc->isrouter && !(na_hdr->flags & ND6_FLAG_ROUTER))
				nd6_router_gone(nc);

			/* last: sending may recycle the entry */
			if (nc->q != NULL) {
				nd6_send_q(i);
			}

			break;	/* ICMP6_TYPE_NA */
		}
	case ICMP6_TYPE_NS:	/* Neighbor solicitation. */
		{
			struct ns_header *ns_hdr;
			const struct lladdr_option *lladdr_opt;
			ip6_addr_t target_address;
			u8_t accepted;

			/* Check that ns header fits in packet. */
			if (rte_pktmbuf_data_len(p) < sizeof(struct ns_header)) {
				/* @todo debug message */
				rte_pktmbuf_free(p);
				ND6_STATS_INC(nd6.lenerr);
				ND6_STATS_INC(nd6.drop);
				return;
			}

			ns_hdr = rte_pktmbuf_mtod(p, struct ns_header *);

			/* Create an aligned, zoned copy of the target address. */
			ip6_addr_copy_from_packed(target_address,
						  ns_hdr->target_address);
			ip6_addr_assign_zone(&target_address, IP6_UNICAST, inp);

			lladdr_opt = nd6_lladdr_opt(p, sizeof(struct ns_header),
						    ND6_OPTION_TYPE_SOURCE_LLADDR,
						    &bad);

			/* Check a subset of the other RFC 4861 Sec. 7.1.1 requirements. */
			if (IP6H_HOPLIM(ip6_current_header(ip_data_p)) !=
			    ND6_HOPLIM || ns_hdr->code != 0 || bad
			    || ip6_addr_ismulticast(&target_address)) {
				rte_pktmbuf_free(p);
				ND6_STATS_INC(nd6.proterr);
				ND6_STATS_INC(nd6.drop);
				return;
			}

			/* RFC 4861 7.1.1: from ::, only to a solicited-node
			   address and without a source link-layer address */
			if (ip6_addr_isany(ip6_current_src_addr(ip_data_p)) &&
			    (lladdr_opt != NULL ||
			     !ip6_addr_issolicitednode(ip6_current_dest_addr(ip_data_p)))) {
				rte_pktmbuf_free(p);
				ND6_STATS_INC(nd6.proterr);
				ND6_STATS_INC(nd6.drop);
				return;
			}

			/* Check if the target address is configured on the receiving netif. */
			accepted = 0;
			for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; ++i) {
				if ((ip6_addr_isvalid
				     (netif_ip6_addr_state(inp, i))
				     ||
				     (ip6_addr_istentative
				      (netif_ip6_addr_state(inp, i))
				      &&
				      ip6_addr_isany(ip6_current_src_addr
						     (ip_data_p))))
				    && ip6_addr_eq(&target_address,
						   netif_ip6_addr(inp, i))) {
					accepted = 1;
					break;
				}
			}

			/* NS not for us? */
			if (!accepted) {
				rte_pktmbuf_free(p);
				return;
			}

			/* Check for ANY address in src (DAD algorithm). */
			if (ip6_addr_isany(ip6_current_src_addr(ip_data_p))) {
				/* Sender is validating this address. */
				for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; ++i) {
					if (!ip6_addr_isinvalid
					    (netif_ip6_addr_state(inp, i))
					    && ip6_addr_eq(&target_address,
							   netif_ip6_addr(inp,
									  i))) {
						/* Both of us probing it: neither may use it,
						   and a tentative address is never a source
						   (RFC 4862 5.4.3).  Ours already: defend it. */
						if (ip6_addr_istentative
						    (netif_ip6_addr_state
						     (inp, i))) {
							nd6_duplicate_addr_detected
							    (inp, i);
						} else {
							nd6_send_na(inp, ip_data_p,
								    netif_ip6_addr(inp, i),
								    ND6_FLAG_OVERRIDE |
								    ND6_SEND_FLAG_ALLNODES_DEST);
						}
					}
				}
			} else {
				/* Sender is trying to resolve our address. */
				/* their link-layer address: a must only in a multicast
				   solicitation (RFC 4861 4.3) */
				if (lladdr_opt == NULL &&
				    ip6_addr_ismulticast(ip6_current_dest_addr(ip_data_p))) {
					rte_pktmbuf_free(p);
					ND6_STATS_INC(nd6.proterr);
					ND6_STATS_INC(nd6.drop);
					return;
				}

				if (lladdr_opt != NULL) {
					i = nd6_find_neighbor_cache_entry
					    (ip6_current_src_addr(ip_data_p), inp);
					if (i >= 0) {
						/* We already have a record for the solicitor. */
						if (neighbor_cache[i].state ==
						    ND6_INCOMPLETE ||
						    memcmp(neighbor_cache[i].lladdr,
							   lladdr_opt->addr,
							   inp->hwaddr_len) != 0) {
							memcpy(neighbor_cache[i].lladdr,
							       lladdr_opt->addr,
							       inp->hwaddr_len);

							/* Delay probe in case we get confirmation of reachability from upper layer (TCP). */
							neighbor_cache[i].state =
							    ND6_DELAY;
							neighbor_cache[i].counter.
							    delay_time =
							    DPIP_ND6_DELAY_FIRST_PROBE_TIME
							    / ND6_TMR_INTERVAL;
							/* what waited for the address; the
							   entry may be another's after */
							if (neighbor_cache[i].q != NULL)
								nd6_send_q(i);
						}
					} else {
						/* Add their IPv6 address and link-layer address to neighbor cache.
						 * We will need it at least to send a unicast NA message, but most
						 * likely we will also be communicating with this node soon. */
						i = nd6_new_neighbor_cache_entry();
						if (i < 0) {
							/* We couldn't assign a cache entry for this neighbor.
							 * we won't be able to reply. drop it. */
							rte_pktmbuf_free(p);
							ND6_STATS_INC(nd6.memerr);
							return;
						}
						neighbor_cache[i].netif = inp;
						memcpy(neighbor_cache[i].lladdr,
						       lladdr_opt->addr,
						       inp->hwaddr_len);
						ip6_addr_set(&
							     (neighbor_cache[i].
							      next_hop_address),
							     ip6_current_src_addr
							     (ip_data_p));

						/* Receiving a message does not prove reachability: only in one direction.
						 * Delay probe in case we get confirmation of reachability from upper layer (TCP). */
						neighbor_cache[i].state = ND6_DELAY;
						neighbor_cache[i].counter.delay_time =
						    DPIP_ND6_DELAY_FIRST_PROBE_TIME /
						    ND6_TMR_INTERVAL;
					}
				}

				/* Send back a NA for us. Allocate the reply mbuf. */
				nd6_send_na(inp, ip_data_p, &target_address,
					    ND6_FLAG_SOLICITED |
					    ND6_FLAG_OVERRIDE);
			}

			break;	/* ICMP6_TYPE_NS */
		}
	case ICMP6_TYPE_RA:	/* Router Advertisement. */
		{
			struct ra_header *ra_hdr;
			union ra_options optbuf;
			const u8_t *buffer;
			u16_t offset;

			/* Check that RA header fits in packet. */
			if (rte_pktmbuf_data_len(p) < sizeof(struct ra_header)) {
				/* @todo debug message */
				rte_pktmbuf_free(p);
				ND6_STATS_INC(nd6.lenerr);
				ND6_STATS_INC(nd6.drop);
				return;
			}

			ra_hdr = rte_pktmbuf_mtod(p, struct ra_header *);

			/* Check a subset of the other RFC 4861 Sec. 6.1.2 requirements. */
			if (!ip6_addr_islinklocal
			    (ip6_current_src_addr(ip_data_p))
			    || IP6H_HOPLIM(ip6_current_header(ip_data_p)) !=
			    ND6_HOPLIM || ra_hdr->code != 0) {
				rte_pktmbuf_free(p);
				ND6_STATS_INC(nd6.proterr);
				ND6_STATS_INC(nd6.drop);
				return;
			}

			/* RFC 4861 6.1.2: an option of length zero or past the end
			   discards the advertisement, before any of it applies */
			for (offset = sizeof(struct ra_header);
			     offset < rte_pktmbuf_pkt_len(p);
			     offset += *buffer << 3) {
				buffer = rte_pktmbuf_read(p, offset + 1, 1, &optbuf);
				if (buffer == NULL || *buffer == 0 ||
				    (u32_t)*buffer << 3 > rte_pktmbuf_pkt_len(p) - offset)
					goto lenerr_drop_free_return;
			}

			/* If we are sending RS messages, stop. */
			/* ensure at least one solicitation is sent (see RFC 4861, ch. 6.3.7) */
			if ((inp->rs_count < DPIP_ND6_MAX_MULTICAST_SOLICIT) ||
			    (nd6_send_rs(inp) == ERR_OK)) {
				inp->rs_count = 0;
			} else {
				inp->rs_count = 1;
			}

			/* Get the matching default router entry. */
			i = nd6_get_router(ip6_current_src_addr(ip_data_p),
					   inp);
			/* RFC 4861 6.3.4: a zero lifetime lists no router */
			if (i < 0 && ra_hdr->router_lifetime != 0) {
				i = nd6_new_router(ip6_current_src_addr
						   (ip_data_p), inp);
				if (i < 0) {
					/* Could not create a new router entry. */
					rte_pktmbuf_free(p);
					ND6_STATS_INC(nd6.memerr);
					return;
				}
			}

			/* Re-set invalidation timer. */
			if (i >= 0)
				default_router_list[i].invalidation_timer =
				    rte_cpu_to_be_16(ra_hdr->router_lifetime);

			/* Re-set default timer values.  Not from more than a
			   router may advertise: the value is every netif's,
			   and 0xffffffff would end unreachability detection. */
			if (ra_hdr->reachable_time > 0 &&
			    rte_be_to_cpu_32(ra_hdr->reachable_time) <=
			    ND6_MAX_REACHABLE_TIME) {
				reachable_time =
				    rte_be_to_cpu_32(ra_hdr->reachable_time);
			}

			/* @todo set default hop limit... */
			/* ra_hdr->current_hop_limit; */

			/* Offset to options. */
			offset = sizeof(struct ra_header);

			/* Process each option. */
			while ((rte_pktmbuf_pkt_len(p) - offset) >= 2) {
				u8_t option_type;
				u16_t option_len;
				u8_t option_len8_buf;
				const u8_t *option_len8 =
				    rte_pktmbuf_read(p, offset + 1, 1,
						     &option_len8_buf);
				option_len = (*option_len8) << 3;
				buffer = rte_pktmbuf_read(p, offset,
							  RTE_MIN(option_len,
								  (u16_t)sizeof(optbuf)),
							  &optbuf);
				option_type = buffer[0];
				switch (option_type) {
				case ND6_OPTION_TYPE_SOURCE_LLADDR:
					{
						const struct lladdr_option
						    *lladdr_opt;
						s8_t n = nd6_find_neighbor_cache_entry
						    (ip6_current_src_addr(ip_data_p), inp);
						struct nd6_neighbor_cache_entry *nc =
						    n >= 0 ? &neighbor_cache[n] : NULL;
						if (option_len <
						    (ND6_LLADDR_OPTION_MIN_LENGTH
						     + inp->hwaddr_len)) {
							goto lenerr_drop_free_return;
						}
						lladdr_opt =
						    (const struct lladdr_option *)
						    buffer;
						if (nc != NULL &&
						    (nc->state == ND6_INCOMPLETE ||
						     memcmp(nc->lladdr, lladdr_opt->addr,
							    inp->hwaddr_len) != 0)) {
							/* learned or moved: to be confirmed
							   (RFC 4861 6.3.4) */
							memcpy(nc->lladdr, lladdr_opt->addr,
							       inp->hwaddr_len);
							nc->state = ND6_STALE;
							/* what waited for the address; the
							   entry may be another's after */
							if (nc->q != NULL)
								nd6_send_q(n);
						}
						break;
					}
				case ND6_OPTION_TYPE_MTU:
					{
						const struct mtu_option *mtu_opt;
						u32_t mtu32;
						if (option_len <
						    sizeof(struct mtu_option)) {
							goto lenerr_drop_free_return;
						}
						mtu_opt =
						    (const struct mtu_option *)buffer;
						mtu32 =
						    rte_cpu_to_be_32(mtu_opt->mtu);
						if ((mtu32 >=
						     IP6_MIN_MTU_LENGTH)
						    && (mtu32 <= 0xffff)) {
							/* don't set the mtu for IPv6 higher than the netif driver supports */
							inp->mtu6 = inp->mtu ?
							    RTE_MIN(inp->mtu, (u16_t)mtu32) :
							    (u16_t)mtu32;
						}
						break;
					}
				case ND6_OPTION_TYPE_PREFIX_INFO:
					{
						const struct prefix_option
						    *prefix_opt;
						ip6_addr_t prefix_addr;
						if (option_len <
						    sizeof(struct
							   prefix_option)) {
							goto lenerr_drop_free_return;
						}

						prefix_opt =
						    (const struct prefix_option *)
						    buffer;

						/* Get a memory-aligned copy of the prefix. */
						ip6_addr_copy_from_packed
						    (prefix_addr,
						     prefix_opt->prefix);
						ip6_addr_assign_zone
						    (&prefix_addr, IP6_UNICAST,
						     inp);

						if (!ip6_addr_islinklocal
						    (&prefix_addr)) {
							if ((prefix_opt->
							     flags &
							     ND6_PREFIX_FLAG_ON_LINK)
							    && (prefix_opt->
								prefix_length ==
								64)) {
								/* Add to on-link prefix list. */
								u32_t
								    valid_life;
								s8_t prefix;

								valid_life =
								    rte_cpu_to_be_32
								    (prefix_opt->
								     valid_lifetime);

								/* find cache entry for this prefix. */
								prefix =
								    nd6_get_onlink_prefix
								    (&prefix_addr,
								     inp);
								if (prefix < 0
								    &&
								    valid_life >
								    0) {
									/* Create a new cache entry. */
									prefix =
									    nd6_new_onlink_prefix
									    (&prefix_addr,
									     inp);
								}
								if (prefix >= 0) {
									prefix_list
									    [prefix].
									    invalidation_timer
									    =
									    valid_life;
								}
							}
							if (prefix_opt->
							    flags &
							    ND6_PREFIX_FLAG_AUTONOMOUS)
							{
								/* Perform processing for autoconfiguration. */
								nd6_process_autoconfig_prefix
								    (inp,
								     prefix_opt,
								     &prefix_addr);
							}
						}

						break;
					}
				default:
					/* Unrecognized option, skipped. */
					ND6_STATS_INC(nd6.proterr);
					break;
				}
				/* option length is checked earlier to be non-zero to make sure loop ends */
				offset += 8 * (*option_len8);
			}

			break;	/* ICMP6_TYPE_RA */
		}
	case ICMP6_TYPE_RD:	/* Redirect */
		{
			struct redirect_header *redir_hdr;
			const struct lladdr_option *lladdr_opt;
			ip6_addr_t destination_address, target_address;

			/* a router's routes are not a Redirect's to change
			   (RFC 4861 8.2) */
			if (ip_forwarding()) {
				rte_pktmbuf_free(p);
				return;
			}

			/* Check that Redir header fits in packet. */
			if (rte_pktmbuf_data_len(p) <
			    sizeof(struct redirect_header)) {
				/* @todo debug message */
				rte_pktmbuf_free(p);
				ND6_STATS_INC(nd6.lenerr);
				ND6_STATS_INC(nd6.drop);
				return;
			}

			redir_hdr =
			    rte_pktmbuf_mtod(p, struct redirect_header *);

			/* Create an aligned, zoned copy of the destination address. */
			ip6_addr_copy_from_packed(destination_address,
						  redir_hdr->
						  destination_address);
			ip6_addr_assign_zone(&destination_address, IP6_UNICAST,
					     inp);

			lladdr_opt = nd6_lladdr_opt(p, sizeof(struct redirect_header),
						    ND6_OPTION_TYPE_TARGET_LLADDR,
						    &bad);

			/* Check a subset of the other RFC 4861 Sec. 8.1 requirements. */
			if (!ip6_addr_islinklocal
			    (ip6_current_src_addr(ip_data_p))
			    || IP6H_HOPLIM(ip6_current_header(ip_data_p)) !=
			    ND6_HOPLIM || redir_hdr->code != 0 || bad
			    || ip6_addr_ismulticast(&destination_address)) {
				rte_pktmbuf_free(p);
				ND6_STATS_INC(nd6.proterr);
				ND6_STATS_INC(nd6.drop);
				return;
			}

			/* Find dest address in cache */
			dest_idx =
			    nd6_find_destination_cache_entry
			    (&destination_address, inp);
			if (dest_idx < 0) {
				/* Destination not in cache, drop packet. */
				rte_pktmbuf_free(p);
				return;
			}

			/* Create an aligned, zoned copy of the target address. */
			ip6_addr_copy_from_packed(target_address,
						  redir_hdr->target_address);
			ip6_addr_assign_zone(&target_address, IP6_UNICAST, inp);

			/* RFC 4861 8.1: only the destination's current first hop
			   may redirect it (the same address on another link is
			   not it), to a router on the link or to the destination
			   itself */
			if (!ip6_addr_eq(&destination_cache[dest_idx].next_hop_addr,
					 ip6_current_src_addr(ip_data_p)) ||
			    !(ip6_addr_islinklocal(&target_address) ||
			      ip6_addr_zoneless_eq(&target_address, &destination_address))) {
				rte_pktmbuf_free(p);
				ND6_STATS_INC(nd6.proterr);
				ND6_STATS_INC(nd6.drop);
				return;
			}

			/* Set the new target address. */
			ip6_addr_copy(destination_cache[dest_idx].next_hop_addr,
				      target_address);

			/* If Link-layer address of other router is given, try to add to neighbor cache. */
			if (lladdr_opt != NULL) {
				i = nd6_find_neighbor_cache_entry
				    (&target_address, inp);
				if (i < 0) {
					i = nd6_new_neighbor_cache_entry
					    ();
					if (i >= 0) {
						neighbor_cache[i].
						    netif = inp;
						memcpy(neighbor_cache
						       [i].lladdr,
						       lladdr_opt->addr,
						       inp->hwaddr_len);
						ip6_addr_copy
						    (neighbor_cache[i].
						     next_hop_address,
						     target_address);

						/* Receiving a message does not prove reachability: only in one direction.
						 * Delay probe in case we get confirmation of reachability from upper layer (TCP). */
						neighbor_cache[i].
						    state = ND6_DELAY;
						neighbor_cache[i].
						    counter.delay_time =
						    DPIP_ND6_DELAY_FIRST_PROBE_TIME
						    / ND6_TMR_INTERVAL;
					}
				}
				if (i >= 0 && neighbor_cache[i].state == ND6_INCOMPLETE) {
					memcpy(neighbor_cache[i].lladdr,
					       lladdr_opt->addr, inp->hwaddr_len);
					/* Receiving a message does not prove reachability: only in one direction.
					 * Delay probe in case we get confirmation of reachability from upper layer (TCP). */
					neighbor_cache[i].state = ND6_DELAY;
					neighbor_cache[i].counter.delay_time =
					    DPIP_ND6_DELAY_FIRST_PROBE_TIME /
					    ND6_TMR_INTERVAL;
					/* what waited for the address; the
					   entry may be another's after */
					if (neighbor_cache[i].q != NULL)
						nd6_send_q(i);
				} else if (i >= 0 &&
					   memcmp(neighbor_cache[i].lladdr,
						  lladdr_opt->addr,
						  inp->hwaddr_len) != 0) {
					/* moved: to be confirmed (RFC 4861 8.3) */
					memcpy(neighbor_cache[i].lladdr,
					       lladdr_opt->addr, inp->hwaddr_len);
					neighbor_cache[i].state = ND6_STALE;
				}
			}
			break;	/* ICMP6_TYPE_RD */
		}
	case ICMP6_TYPE_PTB:	/* Packet too big */
		{
			struct rte_icmp_hdr *icmp6hdr;	/* Packet too big message */
			struct dpip_ip6_hdr *ip6hdr;	/* IPv6 header of the packet which caused the error */
			u32_t pmtu;
			ip6_addr_t destination_address;

			/* Check that ICMPv6 header + IPv6 header fit in payload */
			if (rte_pktmbuf_data_len(p) <
			    (ICMP6_HLEN + IP6_HLEN)) {
				/* drop short packets */
				rte_pktmbuf_free(p);
				ND6_STATS_INC(nd6.lenerr);
				ND6_STATS_INC(nd6.drop);
				return;
			}

			icmp6hdr = rte_pktmbuf_mtod(p, struct rte_icmp_hdr *);
			ip6hdr =
			    (struct dpip_ip6_hdr *)(rte_pktmbuf_mtod(p, u8_t *)
						    + ICMP6_HLEN);

			/* Create an aligned, zoned copy of the destination address. */
			ip6_addr_copy_from_packed(destination_address,
						  IP6HDR_DEST(ip6hdr));
			ip6_addr_assign_zone(&destination_address, IP6_UNKNOWN,
					     inp);

			/* The MTU field follows the checksum.  RFC 8201 4: a
			   PTB never raises the estimate, nor takes it below the
			   IPv6 minimum (such a PTB is discarded). */
			pmtu = rte_be_to_cpu_32(*(rte_be32_t *)((u8_t *)icmp6hdr + 4));
			if (pmtu < IP6_MIN_MTU_LENGTH ||
			    ip6_addr_isany(&destination_address))
				break;	/* a free slot holds :: */

			/* It is about the way out, whichever netif it came in
			   on: every route to the destination cached, each
			   against the MTU of its own link. */
			for (dest_idx = 0; dest_idx < DPIP_ND6_NUM_DESTINATIONS;
			     dest_idx++) {
				struct nd6_destination_cache_entry *d =
				    &destination_cache[dest_idx];

				if (ip6_addr_eq(&destination_address,
						&d->destination_addr) &&
				    pmtu < nd6_get_destination_mtu(&destination_address,
								   d->netif)) {
					d->pmtu = (u16_t)pmtu;
					d->pmtu_age = 1;
				}
			}

			break;	/* ICMP6_TYPE_PTB */
		}

	default:
		ND6_STATS_INC(nd6.proterr);
		ND6_STATS_INC(nd6.drop);
		break;		/* default */
	}

	rte_pktmbuf_free(p);
	return;
 lenerr_drop_free_return:
	ND6_STATS_INC(nd6.lenerr);
	ND6_STATS_INC(nd6.drop);
	rte_pktmbuf_free(p);
}

/**
 * Periodic timer for Neighbor discovery functions:
 *
 * - Update neighbor reachability states
 * - Update destination cache entries age
 * - Update invalidation timers of default routers and on-link prefixes
 * - Update lifetimes of our addresses
 * - Perform duplicate address detection (DAD) for our addresses
 * - Send router solicitations
 */
void nd6_tmr(void)
{
	s8_t i;
	struct netif *netif;

	/* Process neighbor entries. */
	for (i = 0; i < DPIP_ND6_NUM_NEIGHBORS; i++) {
		switch (neighbor_cache[i].state) {
		case ND6_INCOMPLETE:
			if ((neighbor_cache[i].counter.probes_sent >=
			     DPIP_ND6_MAX_MULTICAST_SOLICIT)
			    && (!neighbor_cache[i].isrouter)) {
				/* Retries exceeded. */
				nd6_free_neighbor_cache_entry(i);
			} else {
				/* Send a NS for this entry. */
				neighbor_cache[i].counter.probes_sent++;
				nd6_send_ns(neighbor_cache[i].netif,
					    &neighbor_cache[i].next_hop_address,
					    ND6_SEND_FLAG_MULTICAST_DEST);
			}
			break;
		case ND6_REACHABLE:
			/* Send queued packets, if any are left. Should have been sent already. */
			if (neighbor_cache[i].q != NULL) {
				nd6_send_q(i);
				/* recycled for a packet's new next hop: the
				   counter is that entry's probes_sent now */
				if (neighbor_cache[i].state != ND6_REACHABLE)
					break;
			}
			if (neighbor_cache[i].counter.reachable_time <=
			    ND6_TMR_INTERVAL) {
				/* Change to stale state. */
				neighbor_cache[i].state = ND6_STALE;
			} else {
				neighbor_cache[i].counter.reachable_time -=
				    ND6_TMR_INTERVAL;
			}
			break;
		case ND6_DELAY:
			if (neighbor_cache[i].counter.delay_time <= 1) {
				/* Change to PROBE state. */
				neighbor_cache[i].state = ND6_PROBE;
				neighbor_cache[i].counter.probes_sent = 0;
			} else {
				neighbor_cache[i].counter.delay_time--;
			}
			break;
		case ND6_PROBE:
			if (neighbor_cache[i].counter.probes_sent >=
			    DPIP_ND6_MAX_MULTICAST_SOLICIT) {
				/* Retries exceeded.  A router stays listed: it may
				   answer at another link-layer address. */
				if (neighbor_cache[i].isrouter) {
					neighbor_cache[i].state = ND6_INCOMPLETE;
					neighbor_cache[i].counter.probes_sent = 0;
					nd6_clear_destinations_via(&neighbor_cache[i]);
				} else {
					nd6_free_neighbor_cache_entry(i);
				}
			} else {
				/* Send a NS for this entry. */
				neighbor_cache[i].counter.probes_sent++;
				nd6_send_ns(neighbor_cache[i].netif,
					    &neighbor_cache[i].next_hop_address, 0);
			}
			break;
		case ND6_NO_ENTRY:
		default:
			/* Do nothing. */
			break;
		}
	}

	/* Process destination entries. */
	for (i = 0; i < DPIP_ND6_NUM_DESTINATIONS; i++) {
		destination_cache[i].age++;
		/* a lowered path MTU is tried again after a while (RFC 8201
		   5.3): 0 reads as the link's in nd6_get_destination_mtu() */
		if (destination_cache[i].pmtu_age != 0 &&
		    (destination_cache[i].pmtu_age += ND6_TMR_INTERVAL) >=
		    DPIP_ND6_PMTU_INCREASE_TIME) {
			destination_cache[i].pmtu = 0;
			destination_cache[i].pmtu_age = 0;
		}
	}

	/* Process router entries. */
	for (i = 0; i < DPIP_ND6_NUM_ROUTERS; i++) {
		if (default_router_list[i].neighbor_entry != NULL) {
			/* Active entry. */
			if (default_router_list[i].invalidation_timer <=
			    ND6_TMR_INTERVAL / 1000) {
				/* No more than 1 second remaining. Clear this entry. Also clear any of
				 * its destination cache entries, as per RFC 4861 Sec. 5.3 and 6.3.5. */
				nd6_router_gone(default_router_list[i].
						neighbor_entry);
			} else {
				default_router_list[i].invalidation_timer -=
				    ND6_TMR_INTERVAL / 1000;
			}
		}
	}

	/* Process prefix entries. */
	for (i = 0; i < DPIP_ND6_NUM_PREFIXES; i++) {
		if (prefix_list[i].netif != NULL) {
			if (prefix_list[i].invalidation_timer <=
			    ND6_TMR_INTERVAL / 1000) {
				/* Entry timed out, remove it */
				prefix_list[i].invalidation_timer = 0;
				prefix_list[i].netif = NULL;
			} else {
				prefix_list[i].invalidation_timer -=
				    ND6_TMR_INTERVAL / 1000;
			}
		}
	}

	/* Process our own addresses, updating address lifetimes and/or DAD state. */
	NETIF_FOREACH(netif) {
		for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; ++i) {
			u8_t addr_state;
			/* Step 1: update address lifetimes (valid and preferred). */
			addr_state = netif_ip6_addr_state(netif, i);
			/* RFC 4862 is not entirely clear as to whether address lifetimes affect
			 * tentative addresses, and is even less clear as to what should happen
			 * with duplicate addresses. We choose to track and update lifetimes for
			 * both those types, although for different reasons:
			 * - for tentative addresses, the line of thought of Sec. 5.7 combined
			 *   with the potentially long period that an address may be in tentative
			 *   state (due to the interface being down) suggests that lifetimes
			 *   should be independent of external factors which would include DAD;
			 * - for duplicate addresses, retiring them early could result in a new
			 *   but unwanted attempt at marking them as valid, while retiring them
			 *   late/never could clog up address slots on the netif.
			 * As a result, we may end up expiring addresses of either type here.
			 */
			if (!ip6_addr_isinvalid(addr_state) &&
			    !netif_ip6_addr_isstatic(netif, i)) {
				u32_t life =
				    netif_ip6_addr_valid_life(netif, i);
				if (life <= ND6_TMR_INTERVAL / 1000) {
					/* The address has expired. */
					netif_ip6_addr_set_valid_life(netif, i,
								      0);
					netif_ip6_addr_set_pref_life(netif, i,
								     0);
					netif_ip6_addr_set_state(netif, i,
								 IP6_ADDR_INVALID);
				} else {
					if (!ip6_addr_life_isinfinite(life)) {
						life -= ND6_TMR_INTERVAL / 1000;
						DPIP_ASSERT
						    ("bad valid lifetime",
						     life !=
						     IP6_ADDR_LIFE_STATIC);
						netif_ip6_addr_set_valid_life
						    (netif, i, life);
					}
					/* The address is still here. Update the preferred lifetime too. */
					life =
					    netif_ip6_addr_pref_life(netif, i);
					if (life <= ND6_TMR_INTERVAL / 1000) {
						/* This case must also trigger if 'life' was already zero, so as to
						 * deal correctly with advertised preferred-lifetime reductions. */
						netif_ip6_addr_set_pref_life
						    (netif, i, 0);
						if (addr_state ==
						    IP6_ADDR_PREFERRED)
							netif_ip6_addr_set_state
							    (netif, i,
							     IP6_ADDR_DEPRECATED);
					} else
					    if (!ip6_addr_life_isinfinite(life))
					{
						life -= ND6_TMR_INTERVAL / 1000;
						netif_ip6_addr_set_pref_life
						    (netif, i, life);
					}
				}
			}
			/* The address state may now have changed, so reobtain it next. */
/* Step 2: update DAD state. */
			addr_state = netif_ip6_addr_state(netif, i);
			if (ip6_addr_istentative(addr_state)) {
				if ((addr_state & IP6_ADDR_TENTATIVE_COUNT_MASK)
				    >= DPIP_IPV6_DUP_DETECT_ATTEMPTS) {
					/* No NA received in response. Mark address as valid. For dynamic
					 * addresses with an expired preferred lifetime, the state is set to
					 * deprecated right away. That should almost never happen, though. */
					addr_state = IP6_ADDR_PREFERRED;
					if (!netif_ip6_addr_isstatic(netif, i)
					    && netif_ip6_addr_pref_life(netif,
									i) ==
					    0) {
						addr_state =
						    IP6_ADDR_DEPRECATED;
					}
netif_ip6_addr_set_state(netif, i,
								 addr_state);
				} else if (netif_is_up(netif)
					   && netif_is_link_up(netif)) {
					/* tentative: set next state by increasing by one */
					netif_ip6_addr_set_state(netif, i,
								 addr_state +
								 1);
					/* Send a NS for this address. Use the unspecified address as source
					 * address in all cases (RFC 4862 Sec. 5.4.2), not in the least
					 * because as it is, we only consider multicast replies for DAD. */
					nd6_send_ns(netif,
						    netif_ip6_addr(netif, i),
						    ND6_SEND_FLAG_MULTICAST_DEST
						    | ND6_SEND_FLAG_ANY_SRC);
				}
			}
		}
	}

	/* Send router solicitation messages, if necessary. */
	if (!nd6_tmr_rs_reduction) {
		nd6_tmr_rs_reduction =
		    (ND6_RTR_SOLICITATION_INTERVAL / ND6_TMR_INTERVAL) - 1;
		NETIF_FOREACH(netif) {
			if ((netif->rs_count > 0) && netif_is_up(netif) &&
			    netif_is_link_up(netif) &&
			    !ip6_addr_isinvalid(netif_ip6_addr_state(netif, 0))
			    &&
			    !ip6_addr_isduplicated(netif_ip6_addr_state
						   (netif, 0))) {
				if (nd6_send_rs(netif) == ERR_OK) {
					netif->rs_count--;
				}
			}
		}
	} else {
		nd6_tmr_rs_reduction--;
	}

}

/**
 * Send a neighbor discovery message: a NS or NA about target, or a RS
 * (target NULL), with our link-layer address unless src is unspecified
 *
 * @param netif the netif on which to send the message
 * @param type ICMP6_TYPE_NS, ICMP6_TYPE_NA or ICMP6_TYPE_RS
 * @param na_flags the NA's ND6_FLAG_*, 0 otherwise
 */
static err_t
nd6_send(struct netif *netif, u8_t type, u8_t na_flags,
	 const ip6_addr_t *target, const ip6_addr_t *src,
	 const ip6_addr_t *dst)
{
	u16_t hlen = target != NULL ? sizeof(struct na_header) :
	    sizeof(struct rs_header);
	/* Option "MUST NOT be included when the source IP address is the unspecified address." */
	u8_t lladdr_opt_len = ip6_addr_isany(src) ? 0 :
	    ((netif->hwaddr_len + 2) + 7) >> 3;
	/* a NS is a NA without flags, a RS stops before the target */
	struct na_header *hdr;
	struct rte_mbuf *p;
	err_t err;

	p = pbuf_alloc(hlen + (lladdr_opt_len << 3));
	if (p == NULL) {
		ND6_STATS_INC(nd6.memerr);
		return ERR_BUF;
	}

	hdr = rte_pktmbuf_mtod(p, struct na_header *);
	memset(hdr, 0, rte_pktmbuf_data_len(p));
	hdr->type = type;
	hdr->flags = na_flags;
	if (target != NULL) {
		ip6_addr_copy_to_packed(hdr->target_address, *target);
	}

	if (lladdr_opt_len != 0) {
		struct lladdr_option *lladdr_opt =
		    (struct lladdr_option *)((u8_t *)hdr + hlen);
		lladdr_opt->type = type == ICMP6_TYPE_NA ?
		    ND6_OPTION_TYPE_TARGET_LLADDR :
		    ND6_OPTION_TYPE_SOURCE_LLADDR;
		lladdr_opt->length = lladdr_opt_len;
		memcpy(lladdr_opt->addr, netif->hwaddr, netif->hwaddr_len);
	}

	hdr->chksum = ip6_chksum_pseudo(p, IP6_NEXTH_ICMP6,
					rte_pktmbuf_data_len(p), src, dst);

	ND6_STATS_INC(nd6.xmit);
	err = ip6_output_if_src(p, src, dst, ND6_HOPLIM, 0, IP6_NEXTH_ICMP6,
				netif);
	rte_pktmbuf_free(p);
	return err;
}

/**
 * Send a neighbor solicitation message
 *
 * @param netif the netif on which to send the message
 * @param target_addr the IPv6 target address for the ND message
 * @param flags one of ND6_SEND_FLAG_*
 */
static void
nd6_send_ns(struct netif *netif, const ip6_addr_t *target_addr, u8_t flags)
{
	const ip6_addr_t *src_addr = IP6_ADDR_ANY6;
	const ip6_addr_t *dest_addr = target_addr;
	ip6_addr_t multicast_address;

	if (!(flags & ND6_SEND_FLAG_ANY_SRC)) {
		int i;
		for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
			if (ip6_addr_isvalid(netif_ip6_addr_state(netif, i)) &&
			    ip6_addr_net_eq(target_addr,
					    netif_ip6_addr(netif, i))) {
				src_addr = netif_ip6_addr(netif, i);
				break;
			}
		}

		/* RFC 4861 7.2.2: else any of ours, e.g. for an on-link
		   prefix we hold no address in */
		if (i == DPIP_IPV6_NUM_ADDRESSES)
			src_addr = ip_2_ip6(ip6_select_source_address(netif, target_addr));
		if (src_addr == NULL) {
			DPIP_DEBUGF(IP6_DEBUG | DPIP_DBG_LEVEL_WARNING,
				    ("ICMPv6 NS: no available src address\n"));
			ND6_STATS_INC(nd6.err);
			return;
		}
	}

	/* Generate the solicited node address for the target address. */
	if (flags & ND6_SEND_FLAG_MULTICAST_DEST) {
		ip6_addr_set_solicitednode(&multicast_address,
					   target_addr->addr[3]);
		ip6_addr_assign_zone(&multicast_address, IP6_MULTICAST, netif);
		dest_addr = &multicast_address;
	}

	nd6_send(netif, ICMP6_TYPE_NS, 0, target_addr, src_addr, dest_addr);
}

/**
 * Send a neighbor advertisement message
 *
 * @param netif the netif on which to send the message
 * @param target_addr the IPv6 target address for the ND message
 * @param flags ND6_FLAG_* and ND6_SEND_FLAG_ALLNODES_DEST
 */
static void
nd6_send_na(struct netif *netif, struct ip_data *ip_data_p,
	    const ip6_addr_t *target_addr, u8_t flags)
{
	const ip6_addr_t *dest_addr = ip6_current_src_addr(ip_data_p);
	ip6_addr_t multicast_address;

	if (ip_forwarding())
		flags |= ND6_FLAG_ROUTER;	/* RFC 4861 7.2.4: we are a router */
	if (flags & ND6_SEND_FLAG_ALLNODES_DEST) {
		ip6_addr_set_allnodes_linklocal(&multicast_address);
		ip6_addr_assign_zone(&multicast_address, IP6_MULTICAST, netif);
		dest_addr = &multicast_address;
	}

	/* the target address is the source */
	nd6_send(netif, ICMP6_TYPE_NA, flags & 0xf0, target_addr, target_addr,
		 dest_addr);
}

/**
 * Send a router solicitation message
 *
 * @param netif the netif on which to send the message
 */
static err_t nd6_send_rs(struct netif *netif)
{
	const ip6_addr_t *src_addr = IP6_ADDR_ANY6;
	ip6_addr_t multicast_address;

	/* Link-local source address, or unspecified address? */
	if (ip6_addr_isvalid(netif_ip6_addr_state(netif, 0))) {
		src_addr = netif_ip6_addr(netif, 0);
	}

	/* Generate the all routers target address. */
	ip6_addr_set_allrouters_linklocal(&multicast_address);
	ip6_addr_assign_zone(&multicast_address, IP6_MULTICAST, netif);

	return nd6_send(netif, ICMP6_TYPE_RS, 0, NULL, src_addr,
			&multicast_address);
}

/**
 * Search for a neighbor cache entry
 *
 * @param ip6addr the IPv6 address of the neighbor
 * @param netif the link it is on
 * @return The neighbor cache entry index that matched, -1 if no
 * entry is found
 */
static s8_t nd6_find_neighbor_cache_entry(const ip6_addr_t *ip6addr,
					  const struct netif *netif)
{
	s8_t i;
	for (i = 0; i < DPIP_ND6_NUM_NEIGHBORS; i++) {
		if (neighbor_cache[i].state != ND6_NO_ENTRY &&
		    neighbor_cache[i].netif == netif &&
		    ip6_addr_eq(ip6addr, &(neighbor_cache[i].next_hop_address))) {
			return i;
		}
	}
	return -1;
}

/**
 * Create a new neighbor cache entry.
 *
 * If no unused entry is found, recycles by preference a STALE, PROBE or
 * DELAY entry, the REACHABLE one closest to expiry, then the INCOMPLETE
 * one with the most probes sent (one without queued packets first).
 * Once half the cache is INCOMPLETE only those are recycled, so that a
 * scan of an on-link prefix cannot push out every neighbor that is known
 * (RFC 6583).  Routers are not recycled.
 *
 * @return The neighbor cache entry index that was created, -1 if no
 * entry could be created
 */
static s8_t nd6_new_neighbor_cache_entry(void)
{
	static const u8_t rank[] = {
		[ND6_INCOMPLETE] = 1, [ND6_REACHABLE] = 3, [ND6_DELAY] = 4,
		[ND6_PROBE] = 5, [ND6_STALE] = 6,
	};
	s8_t i, j = -1;
	u8_t best = 0, unresolved = 0;
	u32_t key = 0;

	for (i = 0; i < DPIP_ND6_NUM_NEIGHBORS; i++) {
		if (neighbor_cache[i].state == ND6_NO_ENTRY)
			return i;
		unresolved += neighbor_cache[i].state == ND6_INCOMPLETE &&
			      !neighbor_cache[i].isrouter;
	}
	for (i = 0; i < DPIP_ND6_NUM_NEIGHBORS; i++) {
		struct nd6_neighbor_cache_entry *e = &neighbor_cache[i];
		u8_t r = rank[e->state];
		u32_t k = 0;

		if (e->isrouter)
			continue;
		if (2 * unresolved >= DPIP_ND6_NUM_NEIGHBORS && e->state != ND6_INCOMPLETE)
			continue;
		if (e->state == ND6_REACHABLE) {
			k = ~e->counter.reachable_time;
		} else if (e->state == ND6_INCOMPLETE) {
			r += e->q == NULL;
			k = e->counter.probes_sent;
		}
		if (r > best || (r == best && k > key)) {
			j = i;
			best = r;
			key = k;
		}
	}
	if (j >= 0)
		nd6_free_neighbor_cache_entry(j);
	return j;
}

/**
 * Will free any resources associated with a neighbor cache
 * entry, and will mark it as unused.
 *
 * @param i the neighbor cache entry index to free
 */
static void nd6_free_neighbor_cache_entry(s8_t i)
{
	if (neighbor_cache[i].isrouter) {
		/* isrouter needs to be cleared before deleting a neighbor cache entry */
		return;
	}

	/* Free any queued packets. */
	if (neighbor_cache[i].q != NULL) {
		nd6_free_q(neighbor_cache[i].q);
		neighbor_cache[i].q = NULL;
	}

	neighbor_cache[i].state = ND6_NO_ENTRY;
	neighbor_cache[i].isrouter = 0;
	neighbor_cache[i].netif = NULL;
	neighbor_cache[i].counter.reachable_time = 0;
	ip6_addr_set_zero(&(neighbor_cache[i].next_hop_address));
}

/**
 * Search for a destination cache entry
 *
 * @param ip6addr the IPv6 address of the destination
 * @param netif the netif the route to it leaves by, NULL for the first
 *              entry of any: the next hop is a neighbor on that link, so
 *              a destination reached through two netifs has two entries
 * @return The destination cache entry index that matched, -1 if no
 * entry is found
 */
static s16_t nd6_find_destination_cache_entry(const ip6_addr_t *ip6addr,
					      const struct netif *netif)
{
	s16_t i;

	/* a free slot holds ::, which is nobody's address */
	if (ip6_addr_isany(ip6addr))
		return -1;
	for (i = 0; i < DPIP_ND6_NUM_DESTINATIONS; i++) {
		if ((netif == NULL || destination_cache[i].netif == netif) &&
		    ip6_addr_eq
		    (ip6addr, &(destination_cache[i].destination_addr))) {
			return i;
		}
	}
	return -1;
}

/**
 * Create a new destination cache entry. If no unused entry is found,
 * will recycle oldest entry.
 *
 * @return The destination cache entry index that was created, -1 if no
 * entry was created
 */
static s16_t nd6_new_destination_cache_entry(void)
{
	s16_t i, j;
	u32_t age;

	/* Find an empty entry. */
	for (i = 0; i < DPIP_ND6_NUM_DESTINATIONS; i++) {
		if (ip6_addr_isany(&(destination_cache[i].destination_addr))) {
			return i;
		}
	}

	/* Find oldest entry. */
	age = 0;
	j = DPIP_ND6_NUM_DESTINATIONS - 1;
	for (i = 0; i < DPIP_ND6_NUM_DESTINATIONS; i++) {
		if (destination_cache[i].age > age) {
			age = destination_cache[i].age;
			j = i;
		}
	}

	return j;
}

/**
 * Forget the destinations whose next hop is this neighbor: next-hop
 * determination is redone for them (RFC 4861 5.2), a router that no longer
 * answers or advertises replaced by another (6.3.5, 7.3.3).
 */
static void
nd6_clear_destinations_via(const struct nd6_neighbor_cache_entry *nbr)
{
	s16_t i;

	for (i = 0; i < DPIP_ND6_NUM_DESTINATIONS; i++) {
		if (destination_cache[i].netif == nbr->netif &&
		    ip6_addr_eq(&destination_cache[i].next_hop_addr,
				&nbr->next_hop_address)) {
			ip6_addr_set_any(&destination_cache[i].destination_addr);
		}
	}
}

/**
 * A neighbor is a default router no more: its lifetime ran out, or it
 * advertises itself as a host.  It leaves the list, and the destinations
 * that went through it choose again.
 */
static void nd6_router_gone(struct nd6_neighbor_cache_entry *nbr)
{
	s8_t i;

	for (i = 0; i < DPIP_ND6_NUM_ROUTERS; i++) {
		if (default_router_list[i].neighbor_entry == nbr) {
			default_router_list[i].neighbor_entry = NULL;
			default_router_list[i].invalidation_timer = 0;
		}
	}
	nbr->isrouter = 0;
	nd6_clear_destinations_via(nbr);
}

/**
 * Clear the destination cache of the routes through a netif.
 */
static void nd6_clear_destination_cache(const struct netif *netif)
{
	int i;

	for (i = 0; i < DPIP_ND6_NUM_DESTINATIONS; i++) {
		if (destination_cache[i].netif == netif)
			ip6_addr_set_any(&destination_cache[i].destination_addr);
	}
}

/**
 * Determine whether an address matches an on-link prefix or the subnet of a
 * statically assigned address.
 *
 * @param ip6addr the IPv6 address to match
 * @return 1 if the address is on-link, 0 otherwise
 */
static int
nd6_is_prefix_in_netif(const ip6_addr_t *ip6addr, struct netif *netif)
{
	s8_t i;

	/* Check to see if the address matches an on-link prefix. */
	for (i = 0; i < DPIP_ND6_NUM_PREFIXES; i++) {
		if ((prefix_list[i].netif == netif) &&
		    (prefix_list[i].invalidation_timer > 0) &&
		    ip6_addr_net_eq(ip6addr, &(prefix_list[i].prefix))) {
			return 1;
		}
	}
	/* Check to see if address prefix matches a manually configured (= static)
	 * address. Static addresses have an implied /64 subnet assignment. Dynamic
	 * addresses (from autoconfiguration) have no implied subnet assignment, and
	 * are thus effectively /128 assignments. See RFC 5942 for more on this. */
	for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
		if (ip6_addr_isvalid(netif_ip6_addr_state(netif, i)) &&
		    netif_ip6_addr_isstatic(netif, i) &&
		    ip6_addr_net_eq(ip6addr, netif_ip6_addr(netif, i))) {
			return 1;
		}
	}
	return 0;
}

/**
 * Select a default router for a destination.
 *
 * This function is used both for routing and for finding a next-hop target for
 * a packet. In the former case, the given netif is NULL, and the returned
 * router entry must be for a netif suitable for sending packets (up, link up).
 * In the latter case, the given netif is not NULL and restricts router choice.
 *
 * @param netif the netif for the outgoing packet, if known
 * @return the default router entry index, or -1 if no suitable
 *         router is found
 */
static s8_t nd6_select_router(struct netif *netif)
{
	struct netif *router_netif;
	s8_t i, j, valid_router;
	static __thread s8_t last_router;

	/* @todo: implement default router preference */

	/* Look for valid routers. A reachable router is preferred. */
	valid_router = -1;
	for (i = 0; i < DPIP_ND6_NUM_ROUTERS; i++) {
		/* Is the router netif both set and appropriate? */
		if (default_router_list[i].neighbor_entry != NULL) {
			router_netif =
			    default_router_list[i].neighbor_entry->netif;
			if ((router_netif != NULL)
			    && (netif != NULL ? netif ==
				router_netif : (netif_is_up(router_netif)
						&&
						netif_is_link_up
						(router_netif)))) {
				/* Is the router valid, i.e., reachable or probably reachable as per
				 * RFC 4861 Sec. 6.3.6? Note that we will never return a router that
				 * has no neighbor cache entry, due to the netif association tests. */
				if (default_router_list[i].neighbor_entry->
				    state != ND6_INCOMPLETE) {
					/* Is the router known to be reachable? */
					if (default_router_list[i].
					    neighbor_entry->state ==
					    ND6_REACHABLE) {
						return i;	/* valid and reachable - done! */
					} else if (valid_router < 0) {
						valid_router = i;	/* valid but not known to be reachable */
					}
				}
			}
		}
	}
	if (valid_router >= 0) {
		return valid_router;
	}

	/* Look for any router for which we have any information at all. */
	/* last_router is used for round-robin selection of incomplete routers, as
	 * recommended in RFC 4861 Sec. 6.3.6 point (2). Advance only when picking a
	 * route, to select the same router as next-hop target in the common case. */
	if ((netif == NULL) && (++last_router >= DPIP_ND6_NUM_ROUTERS)) {
		last_router = 0;
	}
	i = last_router;
	for (j = 0; j < DPIP_ND6_NUM_ROUTERS; j++) {
		if (default_router_list[i].neighbor_entry != NULL) {
			router_netif =
			    default_router_list[i].neighbor_entry->netif;
			if ((router_netif != NULL)
			    && (netif != NULL ? netif ==
				router_netif : (netif_is_up(router_netif)
						&&
						netif_is_link_up
						(router_netif)))) {
				return i;
			}
		}
		if (++i >= DPIP_ND6_NUM_ROUTERS) {
			i = 0;
		}
	}

	/* no suitable router found. */
	return -1;
}

/**
 * Find a router-announced route to the given destination. This route may be
 * based on an on-link prefix or a default router.
 *
 * If a suitable route is found, the returned netif is guaranteed to be in a
 * suitable state (up, link up) to be used for packet transmission.
 *
 * @param ip6addr the destination IPv6 address
 * @return the netif to use for the destination, or NULL if none found
 */
struct netif *nd6_find_route(const ip6_addr_t *ip6addr)
{
	struct netif *netif;
	s8_t i;

	/* @todo decide if it makes sense to check the destination cache first */

	/* Check if there is a matching on-link prefix. There may be multiple
	 * matches. Pick the first one that is associated with a suitable netif. */
	for (i = 0; i < DPIP_ND6_NUM_PREFIXES; ++i) {
		netif = prefix_list[i].netif;
		if ((netif != NULL)
		    && ip6_addr_net_eq(&prefix_list[i].prefix, ip6addr)
		    && netif_is_up(netif) && netif_is_link_up(netif)) {
			return netif;
		}
	}

	/* No on-link prefix match. Find a router that can forward the packet. */
	i = nd6_select_router(NULL);
	if (i >= 0) {
		DPIP_ASSERT("selected router must have a neighbor entry",
			    default_router_list[i].neighbor_entry != NULL);
		return default_router_list[i].neighbor_entry->netif;
	}

	return NULL;
}

/**
 * Find an entry for a default router.
 *
 * @param router_addr the IPv6 address of the router
 * @param netif the netif on which the router is found
 * @return the index of the router entry, or -1 if not found
 */
static s8_t nd6_get_router(const ip6_addr_t *router_addr, struct netif *netif)
{
	s8_t i;

	/* Look for router. */
	for (i = 0; i < DPIP_ND6_NUM_ROUTERS; i++) {
		if ((default_router_list[i].neighbor_entry != NULL) &&
		    netif == default_router_list[i].neighbor_entry->netif
		    && ip6_addr_eq(router_addr,
				   &(default_router_list[i].neighbor_entry->
				     next_hop_address))) {
			return i;
		}
	}

	/* router not found. */
	return -1;
}

/**
 * Create a new entry for a default router.
 *
 * @param router_addr the IPv6 address of the router
 * @param netif the netif on which the router is connected, if known
 * @return the index on the router table, or -1 if could not be created
 */
static s8_t nd6_new_router(const ip6_addr_t *router_addr, struct netif *netif)
{
	s8_t router_index;
	s8_t free_router_index;
	s8_t neighbor_index;

	/* Do we have a neighbor entry for this router? */
	neighbor_index = nd6_find_neighbor_cache_entry(router_addr, netif);
	if (neighbor_index < 0) {
		/* Create a neighbor entry for this router. */
		neighbor_index = nd6_new_neighbor_cache_entry();
		if (neighbor_index < 0) {
			/* Could not create neighbor entry for this router. */
			return -1;
		}
		ip6_addr_set(&(neighbor_cache[neighbor_index].next_hop_address),
			     router_addr);
		neighbor_cache[neighbor_index].netif = netif;
		neighbor_cache[neighbor_index].state = ND6_INCOMPLETE;
		neighbor_cache[neighbor_index].counter.probes_sent = 1;
		nd6_send_ns(netif, router_addr, ND6_SEND_FLAG_MULTICAST_DEST);
	}

	/* Mark neighbor as router. */
	neighbor_cache[neighbor_index].isrouter = 1;

	/* Look for empty entry. */
	free_router_index = DPIP_ND6_NUM_ROUTERS;
	for (router_index = DPIP_ND6_NUM_ROUTERS - 1; router_index >= 0;
	     router_index--) {
		/* check if router already exists (this is a special case for 2 netifs on the same subnet
		   - e.g. wifi and cable) */
		if (default_router_list[router_index].neighbor_entry ==
		    &(neighbor_cache[neighbor_index])) {
			return router_index;
		}
		if (default_router_list[router_index].neighbor_entry == NULL) {
			/* remember lowest free index to create a new entry */
			free_router_index = router_index;
		}
	}
	if (free_router_index < DPIP_ND6_NUM_ROUTERS) {
		default_router_list[free_router_index].neighbor_entry =
		    &(neighbor_cache[neighbor_index]);
		return free_router_index;
	}

	/* Could not create a router entry. */

	/* Mark neighbor entry as not-router. Entry might be useful as neighbor still. */
	neighbor_cache[neighbor_index].isrouter = 0;

	/* router not found. */
	return -1;
}

/**
 * Find the cached entry for an on-link prefix.
 *
 * @param prefix the IPv6 prefix that is on-link
 * @param netif the netif on which the prefix is on-link
 * @return the index on the prefix table, or -1 if not found
 */
static s8_t nd6_get_onlink_prefix(const ip6_addr_t *prefix, struct netif *netif)
{
	s8_t i;

	/* Look for prefix in list. */
	for (i = 0; i < DPIP_ND6_NUM_PREFIXES; ++i) {
		if ((ip6_addr_net_eq(&(prefix_list[i].prefix), prefix)) &&
		    (prefix_list[i].netif == netif)) {
			return i;
		}
	}

	/* Entry not available. */
	return -1;
}

/**
 * Creates a new entry for an on-link prefix.
 *
 * @param prefix the IPv6 prefix that is on-link
 * @param netif the netif on which the prefix is on-link
 * @return the index on the prefix table, or -1 if not created
 */
static s8_t nd6_new_onlink_prefix(const ip6_addr_t *prefix, struct netif *netif)
{
	s8_t i;

	/* Create new entry. */
	for (i = 0; i < DPIP_ND6_NUM_PREFIXES; ++i) {
		if ((prefix_list[i].netif == NULL) ||
		    (prefix_list[i].invalidation_timer == 0)) {
			/* Found empty prefix entry. */
			prefix_list[i].netif = netif;
			ip6_addr_set(&(prefix_list[i].prefix), prefix);
			return i;
		}
	}

	/* Entry not available. */
	return -1;
}

/**
 * Determine the next hop for a destination. Will determine if the
 * destination is on-link, else a suitable on-link router is selected.
 *
 * The last entry index is cached for fast entry search.
 *
 * @param ip6addr the destination address
 * @param netif the netif on which the packet will be sent
 * @return the neighbor cache entry for the next hop, ERR_RTE if no
 *         suitable next hop was found, ERR_MEM if no cache entry
 *         could be created
 */
static s8_t
nd6_get_next_hop_entry(const ip6_addr_t *ip6addr, struct netif *netif)
{
	s8_t i;
	s16_t dst_idx;
	struct nd6_destination_cache_entry *dest;

	if (netif->hints != NULL) {
		/* per-pcb cached entry was given */
		netif_addr_idx_t addr_hint = netif->hints->addr_hint;
		if (addr_hint < DPIP_ND6_NUM_DESTINATIONS) {
			nd6_cached_destination_index = addr_hint;
		}
	}

	DPIP_ASSERT("sane cache index",
		    nd6_cached_destination_index < DPIP_ND6_NUM_DESTINATIONS);

	/* Look for ip6addr in destination cache. */
	dest = &destination_cache[nd6_cached_destination_index];
	if (dest->netif == netif &&
	    ip6_addr_eq(ip6addr, &dest->destination_addr)) {
		/* the cached entry index is the right one! */
		/* do nothing. */
		ND6_STATS_INC(nd6.cachehit);
	} else {
		/* Search destination cache. */
		dst_idx = nd6_find_destination_cache_entry(ip6addr, netif);
		if (dst_idx >= 0) {
			/* found destination entry. make it our new cached index. */
			DPIP_ASSERT("type overflow",
				    (size_t)dst_idx < NETIF_ADDR_IDX_MAX);
			nd6_cached_destination_index =
			    (netif_addr_idx_t) dst_idx;
			dest = &destination_cache[dst_idx];
		} else {
			/* Not found. Create a new destination entry. */
			dst_idx = nd6_new_destination_cache_entry();
			if (dst_idx >= 0) {
				/* got new destination entry. make it our new cached index. */
				DPIP_ASSERT("type overflow",
					    (size_t)dst_idx <
					    NETIF_ADDR_IDX_MAX);
				nd6_cached_destination_index =
				    (netif_addr_idx_t) dst_idx;
				dest = &destination_cache[dst_idx];
			} else {
				/* Could not create a destination cache entry. */
				return ERR_MEM;
			}

			/* Copy dest address to destination cache. */
			ip6_addr_set(&dest->destination_addr, ip6addr);
			dest->netif = netif;

			/* Now find the next hop. is it a neighbor? */
			if (ip6_addr_islinklocal(ip6addr) ||
			    nd6_is_prefix_in_netif(ip6addr, netif)) {
				/* Destination in local link. */
				dest->pmtu = 0;
				dest->pmtu_age = 0;
				ip6_addr_copy(dest->next_hop_addr,
					      dest->destination_addr);
			} else {
				/* We need to select a router. */
				i = nd6_select_router(netif);
				if (i < 0) {
					/* No router found. */
					ip6_addr_set_any(&dest->
							 destination_addr);
					return ERR_RTE;
				}
				dest->pmtu = 0;
				dest->pmtu_age = 0;
				ip6_addr_copy(dest->next_hop_addr,
					      default_router_list[i].
					      neighbor_entry->next_hop_address);
			}
		}
		if (netif->hints != NULL) {
			/* per-pcb cached entry was given */
			netif->hints->addr_hint = nd6_cached_destination_index;
		}
	}

	/* Look in neighbor cache for the next-hop address. */
	if (neighbor_cache[dest->cached_neighbor_idx].netif == netif &&
	    ip6_addr_eq(&dest->next_hop_addr,
			&(neighbor_cache[dest->cached_neighbor_idx].
			  next_hop_address))) {
		/* Cache hit. */
		/* Do nothing. */
		ND6_STATS_INC(nd6.cachehit);
	} else {
		i = nd6_find_neighbor_cache_entry(&dest->next_hop_addr, netif);
		if (i >= 0) {
			/* Found a matching record, make it new cached entry. */
			dest->cached_neighbor_idx = i;
		} else {
			/* Neighbor not in cache. Make a new entry. */
			i = nd6_new_neighbor_cache_entry();
			if (i >= 0) {
				/* got new neighbor entry. make it our new cached index. */
				dest->cached_neighbor_idx = i;
			} else {
				/* Could not create a neighbor cache entry. */
				return ERR_MEM;
			}

			/* Initialize fields. */
			ip6_addr_copy(neighbor_cache[i].next_hop_address,
				      dest->next_hop_addr);
			neighbor_cache[i].isrouter = 0;
			neighbor_cache[i].netif = netif;
			neighbor_cache[i].state = ND6_INCOMPLETE;
			neighbor_cache[i].counter.probes_sent = 1;
			nd6_send_ns(netif, &neighbor_cache[i].next_hop_address,
				    ND6_SEND_FLAG_MULTICAST_DEST);
		}
	}

	/* Reset this destination's age. */
	dest->age = 0;

	return dest->cached_neighbor_idx;
}

/**
 * Queue a packet for a neighbor.
 *
 * @param neighbor_index the index in the neighbor cache table
 * @param q packet to be queued
 * @return ERR_OK if succeeded, ERR_MEM if out of memory
 */
static err_t nd6_queue_packet(s8_t neighbor_index, struct rte_mbuf *q)
{
	struct nd6_q_entry *new_entry, *r;

	/* referencing the old mbuf is enough */
	rte_pktmbuf_refcnt_update(q, 1);

	new_entry = NULL;
	if (nd6_queue_size < MEMP_NUM_ND6_QUEUE)
		new_entry = (struct nd6_q_entry *)memp_malloc(MEMP_ND6_QUEUE);
	if (new_entry == NULL && neighbor_cache[neighbor_index].q != NULL) {
		/* Free oldest packet (as per RFC recommendation) */
		r = neighbor_cache[neighbor_index].q;
		neighbor_cache[neighbor_index].q = r->next;
		r->next = NULL;
		nd6_free_q(r);
		new_entry = (struct nd6_q_entry *)memp_malloc(MEMP_ND6_QUEUE);
	}
	if (new_entry == NULL) {
		rte_pktmbuf_free(q);
		DPIP_DEBUGF(DPIP_DBG_TRACE,
			    ("ipv6: could not queue packet %p (out of memory)\n",
			     (void *)q));
		return ERR_MEM;
	}
	nd6_queue_size++;
	new_entry->next = NULL;
	new_entry->p = q;
	if (neighbor_cache[neighbor_index].q != NULL) {
		/* queue was already existent, append the new entry to the end */
		r = neighbor_cache[neighbor_index].q;
		while (r->next != NULL) {
			r = r->next;
		}
		r->next = new_entry;
	} else {
		/* queue did not exist, first item in queue */
		neighbor_cache[neighbor_index].q = new_entry;
	}
	DPIP_DEBUGF(DPIP_DBG_TRACE,
		    ("ipv6: queued packet %p on neighbor entry %" S16_F "\n",
		     (void *)q, (s16_t) neighbor_index));
	return ERR_OK;
}

/**
 * Free a complete queue of nd6 q entries
 *
 * @param q a queue of nd6_q_entry to free
 */
static void nd6_free_q(struct nd6_q_entry *q)
{
	struct nd6_q_entry *r;
	DPIP_ASSERT("q != NULL", q != NULL);
	DPIP_ASSERT("q->p != NULL", q->p != NULL);
	while (q) {
		r = q;
		q = q->next;
		DPIP_ASSERT("r->p != NULL", (r->p != NULL));
		rte_pktmbuf_free(r->p);
		memp_free(MEMP_ND6_QUEUE, r);
		nd6_queue_size--;
	}
}

/**
 * Send queued packets for a neighbor
 *
 * @param i the neighbor to send packets to
 */
static void nd6_send_q(s8_t i)
{
	struct netif *netif = neighbor_cache[i].netif;
	struct nd6_q_entry *q = neighbor_cache[i].q, *next;
	struct dpip_ip6_hdr *ip6hdr;
	ip6_addr_t dest;

	/* The list is detached first: a packet's next hop may no longer be
	   this neighbor (a Redirect while it waited), and resolving the new
	   one can recycle this very entry and queue the packet on it again. */
	neighbor_cache[i].q = NULL;
	for (; q != NULL; q = next) {
		next = q->next;
		/* Get ipv6 header. */
		ip6hdr = rte_pktmbuf_mtod(q->p, struct dpip_ip6_hdr *);
		/* Create an aligned copy. */
		ip6_addr_copy_from_packed(dest, IP6HDR_DEST(ip6hdr));
		/* Restore the zone, if applicable. */
		ip6_addr_assign_zone(&dest, IP6_UNKNOWN, netif);
		/* send the queued IPv6 packet */
		netif->output_ip6(netif, q->p, &dest);
		/* free the queued IP packet */
		rte_pktmbuf_free(q->p);
		/* now queue entry can be freed */
		memp_free(MEMP_ND6_QUEUE, q);
		nd6_queue_size--;
	}
}

/**
 * Send an IPv6 packet in an Ethernet frame: to the multicast MAC for a
 * multicast destination, else to the next hop's link-layer address, the
 * packet queued while that is being resolved.
 *
 * @return ERR_OK, ERR_RTE if there is no next hop, or ERR_MEM
 */
err_t
ethip6_output(struct netif *netif, struct rte_mbuf *q,
	      const ip6_addr_t *ip6addr)
{
	struct eth_addr dest = {.addr_bytes = { 0x33, 0x33 } };
	s8_t i;

	if (ip6_addr_ismulticast(ip6addr)) {
		memcpy(&dest.addr_bytes[2], &ip6addr->addr[3], 4);
		return ethernet_output(netif, q,
				       (const struct eth_addr *)netif->hwaddr,
				       &dest, ETHTYPE_IPV6);
	}

	i = nd6_get_next_hop_entry(ip6addr, netif);
	if (i < 0) {
		return i;
	}

	if (neighbor_cache[i].state == ND6_STALE) {
		neighbor_cache[i].state = ND6_DELAY;
		neighbor_cache[i].counter.delay_time =
		    DPIP_ND6_DELAY_FIRST_PROBE_TIME / ND6_TMR_INTERVAL;
	}
	/* PROBE too: the unicast probes themselves come through here */
	if (neighbor_cache[i].state != ND6_REACHABLE &&
	    neighbor_cache[i].state != ND6_DELAY &&
	    neighbor_cache[i].state != ND6_PROBE) {
		return nd6_queue_packet(i, q);
	}

	memcpy(dest.addr_bytes, neighbor_cache[i].lladdr, ETH_HWADDR_LEN);
	return ethernet_output(netif, q, (const struct eth_addr *)netif->hwaddr,
			       &dest, ETHTYPE_IPV6);
}

/**
 * Get the Path MTU for a destination.
 *
 * @param ip6addr the destination address
 * @param netif the netif on which the packet will be sent
 * @return the Path MTU, if known, or the netif default MTU
 */
u16_t nd6_get_destination_mtu(const ip6_addr_t *ip6addr, struct netif *netif)
{
	s16_t i;

	if (netif != NULL && netif->hints != NULL &&
	    netif->hints->addr_hint < DPIP_ND6_NUM_DESTINATIONS &&
	    destination_cache[netif->hints->addr_hint].netif == netif &&
	    ip6_addr_eq(ip6addr,
			&destination_cache[netif->hints->addr_hint].destination_addr))
		i = netif->hints->addr_hint;
	else
		i = nd6_find_destination_cache_entry(ip6addr, netif);
	/* a PTB's estimate holds while below the link's, which an RA may
	   have lowered since */
	if (i >= 0 && destination_cache[i].pmtu > 0 &&
	    (netif == NULL || netif_mtu6(netif) == 0 ||
	     destination_cache[i].pmtu < netif_mtu6(netif)))
		return destination_cache[i].pmtu;

	if (netif != NULL) {
		return netif_mtu6(netif);
	}

	return IP6_MIN_MTU_LENGTH;	/* Minimum MTU */
}

/**
 * Provide the Neighbor discovery process with a hint that a
 * destination is reachable. Called by tcp_receive when ACKs are
 * received or sent (as per RFC). This is useful to avoid sending
 * NS messages every 30 seconds.
 *
 * @param ip6addr the destination address which is know to be reachable
 *                by an upper layer protocol (TCP)
 */
void nd6_reachability_hint(const ip6_addr_t *ip6addr)
{
	s8_t i;
	s16_t dst_idx;
	struct nd6_destination_cache_entry *dest;

	/* Find destination in cache. */
	if (ip6_addr_eq
	    (ip6addr,
	     &(destination_cache[nd6_cached_destination_index].
	       destination_addr))) {
		dst_idx = nd6_cached_destination_index;
		ND6_STATS_INC(nd6.cachehit);
	} else {
		dst_idx = nd6_find_destination_cache_entry(ip6addr, NULL);
	}
	if (dst_idx < 0) {
		return;
	}

	/* Find next hop neighbor in cache. */
	dest = &destination_cache[dst_idx];
	i = dest->cached_neighbor_idx;
	if (neighbor_cache[i].netif != dest->netif ||
	    !ip6_addr_eq(&dest->next_hop_addr,
			 &(neighbor_cache[i].next_hop_address))) {
		return;
	}
	ND6_STATS_INC(nd6.cachehit);

	/* For safety: don't set as reachable if we don't have a LL address yet. Misuse protection. */
	if (neighbor_cache[i].state == ND6_INCOMPLETE
	    || neighbor_cache[i].state == ND6_NO_ENTRY) {
		return;
	}

	/* Set reachability state. */
	neighbor_cache[i].state = ND6_REACHABLE;
	neighbor_cache[i].counter.reachable_time = reachable_time;
}

/**
 * Remove all prefix, neighbor_cache and router entries of the specified netif.
 *
 * @param netif points to a network interface
 */
void nd6_cleanup_netif(struct netif *netif)
{
	u8_t i;
	s8_t router_index;
	for (i = 0; i < DPIP_ND6_NUM_PREFIXES; i++) {
		if (prefix_list[i].netif == netif) {
			prefix_list[i].netif = NULL;
		}
	}
	for (i = 0; i < DPIP_ND6_NUM_NEIGHBORS; i++) {
		if (neighbor_cache[i].netif == netif) {
			for (router_index = 0;
			     router_index < DPIP_ND6_NUM_ROUTERS;
			     router_index++) {
				if (default_router_list[router_index].
				    neighbor_entry == &neighbor_cache[i]) {
					default_router_list[router_index].
					    neighbor_entry = NULL;
				}
			}
			neighbor_cache[i].isrouter = 0;
			nd6_free_neighbor_cache_entry(i);
		}
	}
	nd6_clear_destination_cache(netif);
}

/** Netif was added, set up, or reconnected (link up) */
void nd6_restart_netif(struct netif *netif)
{
	/* Send Router Solicitation messages (see RFC 4861, ch. 6.3.7). */
	netif->rs_count = DPIP_ND6_MAX_MULTICAST_SOLICIT;
}
