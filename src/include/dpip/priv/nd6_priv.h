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

#ifndef DPIP_HDR_ND6_PRIV_H
#define DPIP_HDR_ND6_PRIV_H

#include "dpip/opt.h"

#include "dpip/pbuf.h"
#include "dpip/ip6_addr.h"
#include "dpip/netif.h"

#ifdef __cplusplus
extern "C" {
#endif

/** struct for queueing outgoing packets for unknown address
  * defined here to be accessed by memp.h
  */
struct nd6_q_entry {
	struct nd6_q_entry *next;
	struct rte_mbuf *p;
};

/** Struct for tables. */
struct nd6_neighbor_cache_entry {
	ip6_addr_t next_hop_address;
	struct netif *netif;
	u8_t lladdr[NETIF_MAX_HWADDR_LEN];
	/*u32_t pmtu; */
  /** Pointer to queue of pending outgoing packets on this entry. */
	struct nd6_q_entry *q;
	u8_t state;
	u8_t isrouter;
	union {
		u32_t reachable_time;	/* in milliseconds */
		u32_t delay_time;	/* ticks (ND6_TMR_INTERVAL) */
		u32_t probes_sent;
	} counter;
};

struct nd6_destination_cache_entry {
	ip6_addr_t destination_addr;
	ip6_addr_t next_hop_addr;
	struct netif *netif;	/* the link the next hop is on: an entry per route */
	u16_t pmtu;		/* 0: the link's */
	u8_t cached_neighbor_idx;
	u32_t age;
	u32_t pmtu_age;		/* ms since a Packet Too Big lowered pmtu; 0: it did not */
};

struct nd6_prefix_list_entry {
	ip6_addr_t prefix;
	struct netif *netif;
	u32_t invalidation_timer;	/* in seconds */
};

struct nd6_router_list_entry {
	struct nd6_neighbor_cache_entry *neighbor_entry;
	u32_t invalidation_timer;	/* in seconds */
};

enum nd6_neighbor_cache_entry_state {
	ND6_NO_ENTRY = 0,
	ND6_INCOMPLETE,
	ND6_REACHABLE,
	ND6_STALE,
	ND6_DELAY,
	ND6_PROBE
};

#define ND6_HOPLIM 255		/* maximum hop limit, required in all ND packets */

#define ND6_2HRS 7200		/* two hours, expressed in number of seconds */

/* nd6.c's, for the unit tests to look at */
extern __thread struct nd6_neighbor_cache_entry neighbor_cache[];

#ifdef __cplusplus
}
#endif
#endif				/* DPIP_HDR_ND6_PRIV_H */
