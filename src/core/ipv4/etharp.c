/**
 * @file
 * Address Resolution Protocol module for IP over Ethernet
 *
 * Functionally, ARP is divided into two parts. The first maps an IP address
 * to a physical address when sending a packet, and the second part answers
 * requests from other machines for our physical address.
 *
 * This implementation complies with RFC 826 (Ethernet ARP). It supports
 * Gratuitous ARP from RFC3220 (IP Mobility Support for IPv4) section 4.6
 * if an interface calls etharp_gratuitous(our_netif) upon address change.
 */

/*
 * Copyright (c) 2001-2003 Swedish Institute of Computer Science.
 * Copyright (c) 2003-2004 Leon Woestenberg <leon.woestenberg@axon.tv>
 * Copyright (c) 2003-2004 Axon Digital Design B.V., The Netherlands.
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
 */

#include "dpip/opt.h"

#include "dpip/etharp.h"
#include "dpip/memp.h"
#include "dpip/stats.h"
#include "dpip/ethernet.h"

#include <string.h>

/* Re-request a used ARP entry 30 s (15 s by broadcast) before it would
   expire, so that a steadily used connection never sees it time out. */
#define ARP_AGE_REREQUEST_USED_UNICAST   (ARP_MAXAGE - 30)
#define ARP_AGE_REREQUEST_USED_BROADCAST (ARP_MAXAGE - 15)

/* ARP_TMR_INTERVAL ticks (seconds) an entry stays pending after the first
   request; at least 2, or it could expire right after being requested. */
#define ARP_MAXPENDING 5

/** ARP states */
enum etharp_state {
	ETHARP_STATE_EMPTY = 0,
	ETHARP_STATE_PENDING,
	ETHARP_STATE_STABLE,
	ETHARP_STATE_STABLE_REREQUESTING_1,
	ETHARP_STATE_STABLE_REREQUESTING_2
};

struct etharp_entry {
  /** Pointer to queue of pending outgoing packets on this ARP entry. */
	struct etharp_q_entry *q;
	ip4_addr_t ipaddr;
	struct netif *netif;
	struct eth_addr ethaddr;
	u16_t ctime;
	u8_t state;
};

static __thread struct etharp_entry arp_table[ARP_TABLE_SIZE];

/** Try hard to create a new entry - we want the IP address to appear in
    the cache (even if this means removing an active entry or so). */
#define ETHARP_FLAG_TRY_HARD     1
#define ETHARP_FLAG_FIND_ONLY    2

#define ETHARP_SET_ADDRHINT(netif, addrhint)  do { if (((netif) != NULL) && ((netif)->hints != NULL)) { \
                                              (netif)->hints->addr_hint = (addrhint); }} while(0)

/* Check for maximum ARP_TABLE_SIZE */
#if (ARP_TABLE_SIZE > NETIF_ADDR_IDX_MAX)
#error "ARP_TABLE_SIZE must not exceed NETIF_ADDR_IDX_MAX"
#endif

/**
 * Free a complete queue of etharp entries
 *
 * @param q a queue of etharp_q_entry's to free
 */
static void free_etharp_q(struct etharp_q_entry *q)
{
	struct etharp_q_entry *r;
	DPIP_ASSERT("q != NULL", q != NULL);
	while (q) {
		r = q;
		q = q->next;
		DPIP_ASSERT("r->p != NULL", (r->p != NULL));
		rte_pktmbuf_free(r->p);
		memp_free(MEMP_ARP_QUEUE, r);
	}
}

/** Clean up ARP table entries */
static void etharp_free_entry(int i)
{
	/* empty packet queue */
	if (arp_table[i].q != NULL) {
		/* remove all queued packets */
		DPIP_DEBUGF(ETHARP_DEBUG,
			    ("etharp_free_entry: freeing entry %" U16_F
			     ", packet queue %p.\n", (u16_t) i,
			     (void *)(arp_table[i].q)));
		free_etharp_q(arp_table[i].q);
		arp_table[i].q = NULL;
	}
	/* recycle entry for re-use */
	arp_table[i].state = ETHARP_STATE_EMPTY;
	/* for debugging, clean out the complete entry */
	arp_table[i].ctime = 0;
	arp_table[i].netif = NULL;
	ip4_addr_set_zero(&arp_table[i].ipaddr);
	arp_table[i].ethaddr = ethzero;
}

/**
 * Clears expired entries in the ARP table.
 *
 * This function should be called every ARP_TMR_INTERVAL milliseconds (1 second),
 * in order to expire entries in the ARP table.
 */
void etharp_tmr(void)
{
	int i;

	DPIP_DEBUGF(ETHARP_DEBUG, ("etharp_timer\n"));
	/* remove expired entries from the ARP table */
	for (i = 0; i < ARP_TABLE_SIZE; ++i) {
		u8_t state = arp_table[i].state;
		if (state != ETHARP_STATE_EMPTY) {
			arp_table[i].ctime++;
			if ((arp_table[i].ctime >= ARP_MAXAGE) ||
			    ((arp_table[i].state == ETHARP_STATE_PENDING) &&
			     (arp_table[i].ctime >= ARP_MAXPENDING))) {
				/* pending or stable entry has become old! */
				DPIP_DEBUGF(ETHARP_DEBUG,
					    ("etharp_timer: expired %s entry %d.\n",
					     arp_table[i].state >=
					     ETHARP_STATE_STABLE ? "stable" :
					     "pending", i));
				/* clean up entries that have just been expired */
				etharp_free_entry(i);
			} else if (arp_table[i].state ==
				   ETHARP_STATE_STABLE_REREQUESTING_1) {
				/* Don't send more than one request every 2 seconds. */
				arp_table[i].state =
				    ETHARP_STATE_STABLE_REREQUESTING_2;
			} else if (arp_table[i].state ==
				   ETHARP_STATE_STABLE_REREQUESTING_2) {
				/* Reset state to stable, so that the next transmitted packet will
				   re-send an ARP request. */
				arp_table[i].state = ETHARP_STATE_STABLE;
			} else if (arp_table[i].state == ETHARP_STATE_PENDING) {
				/* still pending, resend an ARP query */
				etharp_request(arp_table[i].netif,
					       &arp_table[i].ipaddr);
			}
		}
	}
}

/**
 * Search the ARP table for a matching or new entry.
 *
 * Return a pending or stable ARP entry that matches the address on netif.
 * If no match is found, create a new entry with this address set, but in
 * state ETHARP_EMPTY. The caller must check and possibly change the
 * state of the returned entry.
 *
 * Attempt to create new entries from an empty entry. If no
 * empty entries are available and ETHARP_FLAG_TRY_HARD flag is set, recycle
 * old entries. Heuristic choose the least important entry for recycling.
 *
 * @param ipaddr IP address to find in ARP cache, or to add if not found.
 * @param flags ETHARP_FLAG_*
 * @param netif netif related to this address
 *
 * @return The ARP entry index that matched or is created, ERR_MEM if no
 * entry is found or could be recycled.
 */
static s16_t
etharp_find_entry(const ip4_addr_t *ipaddr, u8_t flags, struct netif *netif)
{
	s16_t old_pending = ARP_TABLE_SIZE, old_stable = ARP_TABLE_SIZE;
	s16_t empty = ARP_TABLE_SIZE;
	s16_t i = 0;
	/* oldest entry with packets on queue */
	s16_t old_queue = ARP_TABLE_SIZE;
	/* its age */
	u16_t age_queue = 0, age_pending = 0, age_stable = 0;

  /**
   * a) do a search through the cache, remember candidates
   * b) select candidate entry
   * c) create new entry
   */

	/* a) in a single search sweep, do all of this
	 * 1) remember the first empty entry (if any)
	 * 2) remember the oldest stable entry, never the gateway's (if any)
	 * 3) remember the oldest pending entry without queued packets (if any)
	 * 4) remember the oldest pending entry with queued packets (if any)
	 * 5) search for a matching IP entry, either pending or stable
	 *    until 5 matches, or all entries are searched for.
	 */

	for (i = 0; i < ARP_TABLE_SIZE; ++i) {
		u8_t state = arp_table[i].state;
		/* no empty entry found yet and now we do find one? */
		if ((empty == ARP_TABLE_SIZE) && (state == ETHARP_STATE_EMPTY)) {
			DPIP_DEBUGF(ETHARP_DEBUG,
				    ("etharp_find_entry: found empty entry %d\n",
				     (int)i));
			/* remember first empty entry */
			empty = i;
		} else if (state != ETHARP_STATE_EMPTY) {
			DPIP_ASSERT
			    ("state == ETHARP_STATE_PENDING || state >= ETHARP_STATE_STABLE",
			     state == ETHARP_STATE_PENDING
			     || state >= ETHARP_STATE_STABLE);
			/* does IP address match IP address in ARP entry? */
			if (ip4_addr_eq(ipaddr, &arp_table[i].ipaddr)
			    && (netif == arp_table[i].netif)) {
				DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
					    ("etharp_find_entry: found matching entry %d\n",
					     (int)i));
				/* found exact IP address match, simply bail out */
				return i;
			}
			/* pending entry? */
			if (state == ETHARP_STATE_PENDING) {
				/* pending with queued packets? */
				if (arp_table[i].q != NULL) {
					if (arp_table[i].ctime >= age_queue) {
						old_queue = i;
						age_queue = arp_table[i].ctime;
					}
				} else
					/* pending without queued packets? */
				{
					if (arp_table[i].ctime >= age_pending) {
						old_pending = i;
						age_pending =
						    arp_table[i].ctime;
					}
				}
				/* stable entry; the gateway's is never recycled, like an ND6 router */
			} else if (!ip4_addr_eq(&arp_table[i].ipaddr,
						netif_ip4_gw(arp_table[i].netif))) {
				if (arp_table[i].ctime >= age_stable) {
					old_stable = i;
					age_stable = arp_table[i].ctime;
				}
			}
		}
	}
	/* { we have no match } => try to create a new entry */

	/* don't create new entry, only search? */
	if (((flags & ETHARP_FLAG_FIND_ONLY) != 0) ||
	    /* or no empty entry found and not allowed to recycle? */
	    ((empty == ARP_TABLE_SIZE)
	     && ((flags & ETHARP_FLAG_TRY_HARD) == 0))) {
		DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
			    ("etharp_find_entry: no empty entry found and not allowed to recycle\n"));
		return (s16_t) ERR_MEM;
	}

	/* b) choose the least destructive entry to recycle:
	 * 1) empty entry
	 * 2) oldest stable entry, never the gateway's
	 * 3) oldest pending entry without queued packets
	 * 4) oldest pending entry with queued packets
	 *
	 * { ETHARP_FLAG_TRY_HARD is set at this point }
	 */

	/* 1) empty entry available? */
	if (empty < ARP_TABLE_SIZE) {
		i = empty;
		DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
			    ("etharp_find_entry: selecting empty entry %d\n",
			     (int)i));
	} else {
		/* 2) found recyclable stable entry? */
		if (old_stable < ARP_TABLE_SIZE) {
			/* recycle oldest stable */
			i = old_stable;
			DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
				    ("etharp_find_entry: selecting oldest stable entry %d\n",
				     (int)i));
			/* no queued packets should exist on stable entries */
			DPIP_ASSERT("arp_table[i].q == NULL",
				    arp_table[i].q == NULL);
			/* 3) found recyclable pending entry without queued packets? */
		} else if (old_pending < ARP_TABLE_SIZE) {
			/* recycle oldest pending */
			i = old_pending;
			DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
				    ("etharp_find_entry: selecting oldest pending entry %d (without queue)\n",
				     (int)i));
			/* 4) found recyclable pending entry with queued packets? */
		} else if (old_queue < ARP_TABLE_SIZE) {
			/* recycle oldest pending (queued packets are free in etharp_free_entry) */
			i = old_queue;
			DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
				    ("etharp_find_entry: selecting oldest pending entry %d, freeing packet queue %p\n",
				     (int)i, (void *)(arp_table[i].q)));
			/* no empty or recyclable entries found */
		} else {
			DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
				    ("etharp_find_entry: no empty or recyclable entries found\n"));
			return (s16_t) ERR_MEM;
		}

		/* { empty or recyclable entry found } */
		DPIP_ASSERT("i < ARP_TABLE_SIZE", i < ARP_TABLE_SIZE);
		etharp_free_entry(i);
	}

	DPIP_ASSERT("i < ARP_TABLE_SIZE", i < ARP_TABLE_SIZE);
	DPIP_ASSERT("arp_table[i].state == ETHARP_STATE_EMPTY",
		    arp_table[i].state == ETHARP_STATE_EMPTY);

	ip4_addr_copy(arp_table[i].ipaddr, *ipaddr);
	arp_table[i].ctime = 0;
	arp_table[i].netif = netif;
return (s16_t) i;
}

/**
 * Update (or insert) a IP/MAC address pair in the ARP cache.
 *
 * If a pending entry is resolved, any queued packets will be sent
 * at this point.
 *
 * @param netif netif related to this entry
 * @param ipaddr IP address of the inserted ARP entry.
 * @param ethaddr Ethernet address of the inserted ARP entry.
 * @param flags ETHARP_FLAG_*
 */
static void
etharp_update_arp_entry(struct netif *netif, const ip4_addr_t *ipaddr,
			struct eth_addr *ethaddr, u8_t flags)
{
	s16_t i;
	DPIP_ASSERT("netif->hwaddr_len == ETH_HWADDR_LEN",
		    netif->hwaddr_len == ETH_HWADDR_LEN);
	DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
		    ("etharp_update_arp_entry: %" U16_F ".%" U16_F ".%" U16_F
		     ".%" U16_F " - %02" X16_F ":%02" X16_F ":%02" X16_F ":%02"
		     X16_F ":%02" X16_F ":%02" X16_F "\n", ip4_addr1_16(ipaddr),
		     ip4_addr2_16(ipaddr), ip4_addr3_16(ipaddr),
		     ip4_addr4_16(ipaddr), (u16_t) ethaddr->addr_bytes[0],
		     (u16_t) ethaddr->addr_bytes[1], (u16_t) ethaddr->addr_bytes[2],
		     (u16_t) ethaddr->addr_bytes[3], (u16_t) ethaddr->addr_bytes[4],
		     (u16_t) ethaddr->addr_bytes[5]));
	/* non-unicast address? */
	if (ip4_addr_isany(ipaddr) ||
	    ip4_addr_isbroadcast(ipaddr, netif) ||
	    ip4_addr_ismulticast(ipaddr)) {
		DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
			    ("etharp_update_arp_entry: will not add non-unicast IP address to ARP cache\n"));
		return;
	}
	/* find or create ARP entry */
	i = etharp_find_entry(ipaddr, flags, netif);
	/* bail out if no entry could be found */
	if (i < 0) {
		return;
	}

	/* mark it stable */
	arp_table[i].state = ETHARP_STATE_STABLE;

	/* record network interface */
	arp_table[i].netif = netif;

	DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
		    ("etharp_update_arp_entry: updating stable entry %" S16_F
		     "\n", i));
	/* update address */
	memcpy(&arp_table[i].ethaddr, ethaddr, ETH_HWADDR_LEN);
	/* reset time stamp */
	arp_table[i].ctime = 0;
	/* this is where we will send out queued packets! */
	while (arp_table[i].q != NULL) {
		struct rte_mbuf *p;
		/* remember remainder of queue */
		struct etharp_q_entry *q = arp_table[i].q;
		/* pop first item off the queue */
		arp_table[i].q = q->next;
		/* get the packet pointer */
		p = q->p;
		/* now queue entry can be freed */
		memp_free(MEMP_ARP_QUEUE, q);
		/* send the queued IP packet */
		ethernet_output(netif, p, (struct eth_addr *)(netif->hwaddr),
				ethaddr, ETHTYPE_IP);
		/* free the queued IP packet */
		rte_pktmbuf_free(p);
	}
}

/**
 * Remove all ARP table entries of the specified netif.
 *
 * @param netif points to a network interface
 */
void etharp_cleanup_netif(struct netif *netif)
{
	int i;

	for (i = 0; i < ARP_TABLE_SIZE; ++i) {
		u8_t state = arp_table[i].state;
		if ((state != ETHARP_STATE_EMPTY)
		    && (arp_table[i].netif == netif)) {
			etharp_free_entry(i);
		}
	}
}

/**
 * Finds (stable) ethernet/IP address pair from ARP table
 * using interface and IP address index.
 * @note the addresses in the ARP table are in network order!
 *
 * @param netif points to interface index
 * @param ipaddr points to the (network order) IP address index
 * @param eth_ret points to return pointer
 * @param ip_ret points to return pointer
 * @return table index if found, -1 otherwise
 */
ssize_t
etharp_find_addr(struct netif *netif, const ip4_addr_t *ipaddr,
		 struct eth_addr **eth_ret, const ip4_addr_t **ip_ret)
{
	s16_t i;

	DPIP_ASSERT("eth_ret != NULL && ip_ret != NULL",
		    eth_ret != NULL && ip_ret != NULL);

	i = etharp_find_entry(ipaddr, ETHARP_FLAG_FIND_ONLY, netif);
	if ((i >= 0) && (arp_table[i].state >= ETHARP_STATE_STABLE)) {
		*eth_ret = &arp_table[i].ethaddr;
		*ip_ret = &arp_table[i].ipaddr;
		return i;
	}
	return -1;
}

/**
 * Send an ARP packet from netif's own addresses
 *
 * @param netif the dpip network interface on which to send the ARP packet
 * @param ethdst_addr the destination MAC address for the ethernet header
 * @param hwdst_addr the destination MAC address for the ARP protocol header
 * @param ipdst_addr the destination IP address for the ARP protocol header
 * @param opcode the type of the ARP packet
 * @return ERR_OK if the ARP packet has been sent
 *         ERR_MEM if the ARP packet couldn't be allocated
 *         any other err_t on failure
 */
static err_t
etharp_raw(struct netif *netif, const struct eth_addr *ethdst_addr,
	   const struct eth_addr *hwdst_addr, const ip4_addr_t *ipdst_addr,
	   u16_t opcode)
{
	struct rte_mbuf *p;
	err_t result;
	struct etharp_hdr *hdr;

	DPIP_ASSERT("netif != NULL", netif != NULL);

	/* allocate a pbuf for the outgoing ARP request packet */
	p = pbuf_alloc(sizeof(struct etharp_hdr));
	/* could allocate a pbuf for an ARP request? */
	if (p == NULL) {
		DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE |
			    DPIP_DBG_LEVEL_SERIOUS,
			    ("etharp_raw: could not allocate pbuf for ARP request.\n"));
		ETHARP_STATS_INC(etharp.memerr);
		return ERR_MEM;
	}
	DPIP_ASSERT("check that first pbuf can hold struct etharp_hdr",
		    (rte_pktmbuf_data_len(p) >= sizeof(struct etharp_hdr)));

	hdr = rte_pktmbuf_mtod(p, struct etharp_hdr *);
	DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
		    ("etharp_raw: sending raw ARP packet.\n"));
	hdr->arp_opcode = rte_cpu_to_be_16(opcode);

	DPIP_ASSERT
	    ("netif->hwaddr_len must be the same as ETH_HWADDR_LEN for etharp!",
	     (netif->hwaddr_len == ETH_HWADDR_LEN));

	/* Write the ARP MAC-Addresses */
	memcpy(&hdr->arp_data.arp_sha, netif->hwaddr, ETH_HWADDR_LEN);
	memcpy(&hdr->arp_data.arp_tha, hwdst_addr, ETH_HWADDR_LEN);
	hdr->arp_data.arp_sip = netif_ip4_addr(netif)->addr;
	hdr->arp_data.arp_tip = ipdst_addr->addr;

	hdr->arp_hardware = RTE_BE16(RTE_ARP_HRD_ETHER);
	hdr->arp_protocol = RTE_BE16(ETHTYPE_IP);
	/* set hwlen and protolen */
	hdr->arp_hlen = ETH_HWADDR_LEN;
	hdr->arp_plen = sizeof(ip4_addr_t);

	/* send ARP query */
	result = ethernet_output(netif, p, (struct eth_addr *)netif->hwaddr,
				 ethdst_addr, ETHTYPE_ARP);
	rte_pktmbuf_free(p);	/* the driver holds its own reference */

	ETHARP_STATS_INC(etharp.xmit);
	return result;
}

/**
 * Responds to ARP requests to us. Upon ARP replies to us, add entry to cache
 * send out queued IP packets. Updates cache with snooped address pairs.
 *
 * Should be called for incoming ARP packets. The pbuf in the argument
 * is freed by this function.
 *
 * @param p The ARP packet that arrived on netif. Is freed by this function.
 * @param netif The dpIP network interface on which the ARP packet pbuf arrived.
 */
void etharp_input(struct rte_mbuf *p, struct netif *netif)
{
	struct etharp_hdr *hdr;
	/* these are aligned properly, whereas the ARP header fields might not be */
	ip4_addr_t sipaddr, dipaddr;
	u8_t for_us, from_us;

	DPIP_ERROR("netif != NULL", (netif != NULL), return;
	    );

	/* taken down: its address is not claimed (netif_set_down() emptied
	   the cache, nothing fills it again) */
	if (rte_pktmbuf_data_len(p) < sizeof(struct etharp_hdr) ||
	    !netif_is_up(netif)) {
		rte_pktmbuf_free(p);
		return;
	}

	hdr = rte_pktmbuf_mtod(p, struct etharp_hdr *);

	/* RFC 826 "Packet Reception": */
	if (	    (hdr->arp_hardware != RTE_BE16(RTE_ARP_HRD_ETHER)) ||
	    (hdr->arp_hlen != ETH_HWADDR_LEN) ||
	    (hdr->arp_plen != sizeof(ip4_addr_t)) ||
	    (hdr->arp_protocol != RTE_BE16(ETHTYPE_IP))) {
		DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE |
			    DPIP_DBG_LEVEL_WARNING,
			    ("etharp_input: packet dropped, wrong hw type, hwlen, proto, protolen or ethernet type (%"
			     U16_F "/%" U16_F "/%" U16_F "/%" U16_F ")\n",
			     hdr->arp_hardware, (u16_t) hdr->arp_hlen, hdr->arp_protocol,
			     (u16_t) hdr->arp_plen));
		ETHARP_STATS_INC(etharp.proterr);
		ETHARP_STATS_INC(etharp.drop);
		rte_pktmbuf_free(p);
		return;
	}
	/* RFC 1812 3.3.2: no host's link-layer address is a broadcast or
	   multicast one (believed, every frame for it would go to all) */
	if (!rte_is_valid_assigned_ether_addr(&hdr->arp_data.arp_sha)) {
		ETHARP_STATS_INC(etharp.proterr);
		ETHARP_STATS_INC(etharp.drop);
		rte_pktmbuf_free(p);
		return;
	}
	ETHARP_STATS_INC(etharp.recv);

	sipaddr.addr = hdr->arp_data.arp_sip;
	dipaddr.addr = hdr->arp_data.arp_tip;

	/* this interface is not configured? */
	if (ip4_addr_isany_val(*netif_ip4_addr(netif))) {
		for_us = 0;
		from_us = 0;
	} else {
		/* ARP packet directed to us? */
		for_us = (u8_t) ip4_addr_eq(&dipaddr, netif_ip4_addr(netif));
		/* ARP packet from us? */
		from_us = (u8_t) ip4_addr_eq(&sipaddr, netif_ip4_addr(netif));
	}

	/* ARP message directed to us?
	   -> add IP address in ARP cache; assume requester wants to talk to us,
	   can result in directly sending the queued packets for this host.
	   ARP message not directed to us?
	   ->  update the source IP address in the cache, if present */
	etharp_update_arp_entry(netif, &sipaddr, &(hdr->arp_data.arp_sha),
				for_us ? ETHARP_FLAG_TRY_HARD :
				ETHARP_FLAG_FIND_ONLY);

	/* a request for our address gets a reply; a reply only updated the cache */
	if (hdr->arp_opcode == RTE_BE16(ARP_REQUEST)) {
		if (for_us && !from_us)
			etharp_raw(netif, &hdr->arp_data.arp_sha,
				   &hdr->arp_data.arp_sha, &sipaddr, ARP_REPLY);
	} else if (hdr->arp_opcode != RTE_BE16(ARP_REPLY)) {
		ETHARP_STATS_INC(etharp.err);
	}
	/* free ARP packet */
	rte_pktmbuf_free(p);
}

/** Just a small helper function that sends a pbuf to an ethernet address
 * in the arp_table specified by the index 'arp_idx'.
 */
static err_t
etharp_output_to_arp_index(struct netif *netif, struct rte_mbuf *q,
			   netif_addr_idx_t arp_idx)
{
	DPIP_ASSERT("arp_table[arp_idx].state >= ETHARP_STATE_STABLE",
		    arp_table[arp_idx].state >= ETHARP_STATE_STABLE);
	/* if arp table entry is about to expire: re-request it,
	   but only if its state is ETHARP_STATE_STABLE to prevent flooding the
	   network with ARP requests if this address is used frequently. */
	if (arp_table[arp_idx].state == ETHARP_STATE_STABLE) {
		if (arp_table[arp_idx].ctime >=
		    ARP_AGE_REREQUEST_USED_BROADCAST) {
			/* issue a standard request using broadcast */
			if (etharp_request(netif, &arp_table[arp_idx].ipaddr) ==
			    ERR_OK) {
				arp_table[arp_idx].state =
				    ETHARP_STATE_STABLE_REREQUESTING_1;
			}
		} else if (arp_table[arp_idx].ctime >=
			   ARP_AGE_REREQUEST_USED_UNICAST) {
			/* issue a unicast request (for 15 seconds) to prevent unnecessary broadcast */
			if (etharp_raw(netif, &arp_table[arp_idx].ethaddr, &ethzero,
				       &arp_table[arp_idx].ipaddr,
				       ARP_REQUEST) == ERR_OK) {
				arp_table[arp_idx].state =
				    ETHARP_STATE_STABLE_REREQUESTING_1;
			}
		}
	}

	return ethernet_output(netif, q, (struct eth_addr *)(netif->hwaddr),
			       &arp_table[arp_idx].ethaddr, ETHTYPE_IP);
}

/**
 * Queue a packet on the pending ARP entry for ipaddr, creating the entry
 * and sending an ARP request if there is none (etharp_output found no
 * stable entry). q is not freed by this function.
 *
 * @return
 * - ERR_MEM No more ARP entries available, or could not queue the packet.
 * - ERR_ARG Non-unicast address given, those will not appear in ARP cache.
 */
static err_t
etharp_query(struct netif *netif, const ip4_addr_t *ipaddr, struct rte_mbuf *q)
{
	struct etharp_q_entry *new_entry;
	unsigned int qlen = 0;
	s16_t i;

	/* non-unicast address? */
	if (ip4_addr_isbroadcast(ipaddr, netif) ||
	    ip4_addr_ismulticast(ipaddr) || ip4_addr_isany(ipaddr)) {
		DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
			    ("etharp_query: will not add non-unicast IP address to ARP cache\n"));
		return ERR_ARG;
	}

	i = etharp_find_entry(ipaddr, ETHARP_FLAG_TRY_HARD, netif);
	if (i < 0) {
		DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
			    ("etharp_query: could not create ARP entry, packet dropped\n"));
		ETHARP_STATS_INC(etharp.memerr);
		return (err_t) i;
	}

	if (arp_table[i].state == ETHARP_STATE_EMPTY) {
		arp_table[i].state = ETHARP_STATE_PENDING;
		/* if this request is lost, etharp_tmr re-sends it */
		etharp_request(netif, ipaddr);
	}
	DPIP_ASSERT("arp_table[i].state == ETHARP_STATE_PENDING",
		    arp_table[i].state == ETHARP_STATE_PENDING);

	/* queue the packet, a reference to it is enough */
	new_entry = (struct etharp_q_entry *)memp_malloc(MEMP_ARP_QUEUE);
	if (new_entry == NULL) {
		ETHARP_STATS_INC(etharp.memerr);
		DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
			    ("etharp_query: could not queue packet %p (out of memory)\n",
			     (void *)q));
		return ERR_MEM;
	}
	rte_pktmbuf_refcnt_update(q, 1);
	new_entry->next = NULL;
	new_entry->p = q;
	if (arp_table[i].q != NULL) {
		/* queue was already existent, append the new entry to the end */
		struct etharp_q_entry *r;
		r = arp_table[i].q;
		qlen++;
		while (r->next != NULL) {
			r = r->next;
			qlen++;
		}
		r->next = new_entry;
	} else {
		/* queue did not exist, first item in queue */
		arp_table[i].q = new_entry;
	}
	if (qlen >= ARP_QUEUE_LEN) {
		struct etharp_q_entry *old;
		old = arp_table[i].q;
		arp_table[i].q = arp_table[i].q->next;
		rte_pktmbuf_free(old->p);
		memp_free(MEMP_ARP_QUEUE, old);
	}
	DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
		    ("etharp_query: queued packet %p on ARP entry %" S16_F "\n",
		     (void *)q, i));
	return ERR_OK;
}

/**
 * Resolve and fill-in Ethernet address header for outgoing IP packet.
 *
 * For IP multicast and broadcast, corresponding Ethernet addresses
 * are selected and the packet is transmitted on the link.
 *
 * For unicast addresses, the packet is sent to a stable ARP entry or
 * queued on a pending one. In case the IP address is outside the local
 * network, the IP address of the gateway is used.
 *
 * @param netif The dpIP network interface which the IP packet will be sent on.
 * @param q The mbuf(s) containing the IP packet to be sent.
 * @param ipaddr The IP address of the packet destination.
 *
 * @return
 * - ERR_RTE No route to destination (no gateway to external networks),
 * or the return type of either etharp_query() or ethernet_output().
 */
err_t
etharp_output(struct netif *netif, struct rte_mbuf *q, const ip4_addr_t *ipaddr)
{
	const struct eth_addr *dest;
	struct eth_addr mcastaddr;
	const ip4_addr_t *dst_addr = ipaddr;

	DPIP_ASSERT("netif != NULL", netif != NULL);
	DPIP_ASSERT("q != NULL", q != NULL);
	DPIP_ASSERT("ipaddr != NULL", ipaddr != NULL);

	/* Determine on destination hardware address. Broadcasts and multicasts
	 * are special, other IP addresses are looked up in the ARP table. */

	/* broadcast destination IP address? */
	if (ip4_addr_isbroadcast(ipaddr, netif)) {
		/* broadcast on Ethernet also */
		dest = (const struct eth_addr *)&ethbroadcast;
		/* multicast destination IP address? */
	} else if (ip4_addr_ismulticast(ipaddr)) {
		/* Hash IP multicast address to MAC address. */
		mcastaddr.addr_bytes[0] = LL_IP4_MULTICAST_ADDR_0;
		mcastaddr.addr_bytes[1] = LL_IP4_MULTICAST_ADDR_1;
		mcastaddr.addr_bytes[2] = LL_IP4_MULTICAST_ADDR_2;
		mcastaddr.addr_bytes[3] = ip4_addr2(ipaddr) & 0x7f;
		mcastaddr.addr_bytes[4] = ip4_addr3(ipaddr);
		mcastaddr.addr_bytes[5] = ip4_addr4(ipaddr);
		/* destination Ethernet address is multicast */
		dest = &mcastaddr;
		/* unicast destination IP address? */
	} else {
		netif_addr_idx_t i;
		/* outside local network? if so, this can neither be a global broadcast nor
		   a subnet broadcast. */
		if (!ip4_addr_net_eq
		    (ipaddr, netif_ip4_addr(netif), netif_ip4_netmask(netif))
		    && !ip4_addr_islinklocal(ipaddr)) {
			{
				/* interface has default gateway? */
				if (!ip4_addr_isany_val(*netif_ip4_gw(netif))) {
					/* send to hardware address of default gateway IP address */
					dst_addr = netif_ip4_gw(netif);
					/* no default gateway available */
				} else {
					/* no route to destination error (default gateway missing) */
					return ERR_RTE;
				}
			}
		}
		if (netif->hints != NULL) {
			/* per-pcb cached entry was given */
			netif_addr_idx_t etharp_cached_entry =
			    netif->hints->addr_hint;
			if (etharp_cached_entry < ARP_TABLE_SIZE) {
				if ((arp_table[etharp_cached_entry].state >=
				     ETHARP_STATE_STABLE) &&
				    (arp_table[etharp_cached_entry].netif ==
				     netif) &&
			    (ip4_addr_eq
				     (dst_addr,
				      &arp_table[etharp_cached_entry].
				      ipaddr))) {
					/* the per-pcb-cached entry is stable and the right one! */
					ETHARP_STATS_INC(etharp.cachehit);
					return etharp_output_to_arp_index(netif,
									  q,
									  etharp_cached_entry);
				}
			}
		}

		/* find stable entry: do this here since this is a critical path for
		   throughput and etharp_find_entry() is kind of slow */
		for (i = 0; i < ARP_TABLE_SIZE; i++) {
			if ((arp_table[i].state >= ETHARP_STATE_STABLE) &&
			    (arp_table[i].netif == netif) &&
			(ip4_addr_eq(dst_addr, &arp_table[i].ipaddr))) {
				/* found an existing, stable entry */
				ETHARP_SET_ADDRHINT(netif, i);
				return etharp_output_to_arp_index(netif, q, i);
			}
		}
		/* no stable entry found: queue on a pending one */
		return etharp_query(netif, dst_addr, q);
	}

	/* continuation for multicast/broadcast destinations */
	/* obtain source Ethernet address of the given interface */
	/* send packet directly on the link */
	return ethernet_output(netif, q, (struct eth_addr *)(netif->hwaddr),
			       dest, ETHTYPE_IP);
}

/**
 * Send an ARP request packet asking for ipaddr.
 *
 * @param netif the dpip network interface on which to send the request
 * @param ipaddr the IP address for which to ask
 * @return ERR_OK if the request has been sent
 *         ERR_MEM if the ARP packet couldn't be allocated
 *         any other err_t on failure
 */
err_t etharp_request(struct netif *netif, const ip4_addr_t *ipaddr)
{
	DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
		    ("etharp_request: sending ARP request.\n"));
	return etharp_raw(netif, &ethbroadcast, &ethzero, ipaddr, ARP_REQUEST);
}
