/**
 * @file
 * Network interfaces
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
#ifndef DPIP_HDR_NETIF_H
#define DPIP_HDR_NETIF_H

#include "dpip/opt.h"

#include "dpip/err.h"

#include "dpip/ip_addr.h"

#include "dpip/pbuf.h"
#include "dpip/stats.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NETIF_MAX_HWADDR_LEN 6U

/* Flags.  UP is administrative (netif_set_up()); LINK_UP is the driver's
   or the application's report of the link (netif_set_link_up()); the
   others describe the link and are set by the driver's init function. */
#define NETIF_FLAG_UP           0x01U
#define NETIF_FLAG_BROADCAST    0x02U
#define NETIF_FLAG_LINK_UP      0x04U
#define NETIF_FLAG_ETHARP       0x08U	/* Ethernet with ARP */
#define NETIF_FLAG_ETHERNET     0x10U

/* chksum_flags: which checksums the stack computes on output.  netif_add()
   sets all of them; a driver whose device computes the IPv4, TCP or UDP one
   clears its bit, and the stack then marks the mbuf for it (ol_flags,
   l2/l3/l4_len, the pseudo-header sum).  Input checksums are always
   verified, by the device's ol_flags verdict when it gives one. */
#define NETIF_CHECKSUM_GEN_IP       0x0001
#define NETIF_CHECKSUM_GEN_UDP      0x0002
#define NETIF_CHECKSUM_GEN_TCP      0x0004
#define NETIF_CHECKSUM_ENABLE_ALL   0xFFFF
#define NETIF_CHECKSUM_DISABLE_ALL  0x0000

struct netif;

/* The driver: fills in hwaddr, hwaddr_len, mtu, flags and the output
   functions below, and deinit when it has something to release.  Anything
   but ERR_OK fails netif_add(). */
typedef err_t(*netif_init_fn) (struct netif * netif);

/* IP packet out (data at the IP header) to the next hop ipaddr; on
   Ethernet etharp_output() and ethip6_output(), which resolve the link
   address and call linkoutput.  The caller keeps its mbuf. */
typedef err_t(*netif_output_fn) (struct netif * netif, struct rte_mbuf * p,
				 const ip4_addr_t * ipaddr);
typedef err_t(*netif_output_ip6_fn) (struct netif * netif, struct rte_mbuf * p,
				     const ip6_addr_t * ipaddr);

/* A complete frame onto the link.  The stack keeps its reference to p
   (TCP may retransmit it), so a driver that transmits asynchronously takes
   one of its own: rte_pktmbuf_refcnt_update(p, 1). */
typedef err_t(*netif_linkoutput_fn) (struct netif * netif, struct rte_mbuf * p);
typedef void (*netif_status_callback_fn)(struct netif * netif);

typedef u8_t netif_addr_idx_t;
#define NETIF_ADDR_IDX_MAX 0x7F

/* A pcb's memory of the ARP/ND6 entry last used, to skip the lookup. */
struct netif_hint {
	u8_t addr_hint;
};

struct netif {
	struct netif *next;

	/* IPv4 configuration (netif_set_addr()), network byte order */
	ip_addr_t ip_addr;
	ip_addr_t netmask;
	ip_addr_t gw;

	/* IPv6 addresses, their states (IP6_ADDR_TENTATIVE, ..._VALID, see
	   ip6_addr.h) and remaining lifetimes in seconds; a valid lifetime of
	   IP6_ADDR_LIFE_STATIC (0) marks a static address */
	ip_addr_t ip6_addr[DPIP_IPV6_NUM_ADDRESSES];
	u8_t ip6_addr_state[DPIP_IPV6_NUM_ADDRESSES];
	u32_t ip6_addr_valid_life[DPIP_IPV6_NUM_ADDRESSES];
	u32_t ip6_addr_pref_life[DPIP_IPV6_NUM_ADDRESSES];

	netif_output_fn output;
	netif_linkoutput_fn linkoutput;
	netif_output_ip6_fn output_ip6;

	/* the application's: up/down, link up/down, and netif_remove() */
	netif_status_callback_fn status_callback;
	netif_status_callback_fn link_callback;
	netif_status_callback_fn remove_callback;
	/* the driver's: set by its init, called by netif_remove() last */
	netif_status_callback_fn deinit;
	void *state;		/* the driver's */
	u16_t chksum_flags;	/* NETIF_CHECKSUM_* */
	u16_t mtu;
	u16_t mtu6;		/* mtu, or less when a router advertises it */
	u8_t hwaddr[NETIF_MAX_HWADDR_LEN];
	u8_t hwaddr_len;
	u8_t flags;		/* NETIF_FLAG_* */
	char name[2];
	/* 0..254; the interface index (netif_get_index()) is num + 1 and
	   doubles as the IPv6 zone */
	u8_t num;
	u8_t ip6_autoconfig_enabled;	/* SLAAC from router advertisements */
	u8_t rs_count;		/* router solicitations still to send */
	struct netif_hint *hints;
	/* 802.1Q: non-zero on a VLAN sub-interface of vlan_parent (the netif
	   the driver delivers frames to); tagged on output, matched on input */
	struct netif *vlan_parent;
	u16_t vlan_id;
};

#define NETIF_SET_CHECKSUM_CTRL(netif, chksumflags) do { \
  (netif)->chksum_flags = chksumflags; } while(0)
#define NETIF_CHECKSUM_ENABLED(netif, chksumflag) (((netif) == NULL) || (((netif)->chksum_flags & (chksumflag)) != 0))
#define IF__NETIF_CHECKSUM_ENABLED(netif, chksumflag) if NETIF_CHECKSUM_ENABLED(netif, chksumflag)

/* This instance's interfaces, and the one routes fall back to */
extern __thread struct netif *netif_list;
#define NETIF_FOREACH(netif) for ((netif) = netif_list; (netif) != NULL; (netif) = (netif)->next)
extern __thread struct netif *netif_default;

/* netif_add() without IPv4 addresses; netif_set_addr() sets them later. */
struct netif *netif_add_noaddr(struct netif *netif, void *state,
			       netif_init_fn init);

struct netif *netif_add(struct netif *netif,
			const ip4_addr_t * ipaddr, const ip4_addr_t * netmask,
			const ip4_addr_t * gw, void *state, netif_init_fn init);
void netif_set_addr(struct netif *netif, const ip4_addr_t * ipaddr,
		    const ip4_addr_t * netmask, const ip4_addr_t * gw);
void netif_remove(struct netif *netif);
/* Still added?  For the stack to ask after an application's callback,
   which may netif_remove() the netif its packet came in on; the pointer
   is only compared. */
int netif_is_added(const struct netif *netif);

/* The netif named name[0] name[1] num, as in "ed0"; NULL if none. */
struct netif *netif_find(const char *name);

void netif_set_default(struct netif *netif);

/** @ingroup netif_ip4 */
#define netif_ip4_addr(netif)    ((const ip4_addr_t*)ip_2_ip4(&((netif)->ip_addr)))
/** @ingroup netif_ip4 */
#define netif_ip4_netmask(netif) ((const ip4_addr_t*)ip_2_ip4(&((netif)->netmask)))
/** @ingroup netif_ip4 */
#define netif_ip4_gw(netif)      ((const ip4_addr_t*)ip_2_ip4(&((netif)->gw)))
/** @ingroup netif_ip4 */
#define netif_ip_addr4(netif)    ((const ip_addr_t*)&((netif)->ip_addr))
/** @ingroup netif_ip4 */
#define netif_ip_netmask4(netif) ((const ip_addr_t*)&((netif)->netmask))
/** @ingroup netif_ip4 */
#define netif_ip_gw4(netif)      ((const ip_addr_t*)&((netif)->gw))

#define netif_set_flags(netif, set_flags)     do { (netif)->flags = (u8_t)((netif)->flags |  (set_flags)); } while(0)
#define netif_clear_flags(netif, clr_flags)   do { (netif)->flags = (u8_t)((netif)->flags & (u8_t)(~(clr_flags) & 0xff)); } while(0)
#define netif_is_flag_set(netif, flag)        (((netif)->flags & (flag)) != 0)

void netif_set_up(struct netif *netif);
void netif_set_down(struct netif *netif);
/** @ingroup netif
 * Ask if an interface is up
 */
#define netif_is_up(netif) (((netif)->flags & NETIF_FLAG_UP) ? (u8_t)1 : (u8_t)0)

void netif_set_status_callback(struct netif *netif,
			       netif_status_callback_fn status_callback);
void netif_set_remove_callback(struct netif *netif,
			       netif_status_callback_fn remove_callback);

void netif_set_link_up(struct netif *netif);
void netif_set_link_down(struct netif *netif);
/** Ask if a link is up */
#define netif_is_link_up(netif) (((netif)->flags & NETIF_FLAG_LINK_UP) ? (u8_t)1 : (u8_t)0)

void netif_set_link_callback(struct netif *netif,
			     netif_status_callback_fn link_callback);


err_t netif_input(struct rte_mbuf *p, struct netif *inp);

/* Add netif as the 802.1Q sub-interface of parent with VLAN id vid
   (1..4094): frames tagged vid arriving on parent are its input, and it
   sends tagged frames through parent's driver.  MAC address, MTU and flags
   come from parent; addresses are set as on any netif.  Removing parent
   removes it too.  NULL if vid is invalid or taken. */
struct netif *netif_add_vlan(struct netif *netif, struct netif *parent, u16_t vid);
struct netif *netif_find_vlan(const struct netif *parent, u16_t vid);

/** @ingroup netif_ip6 */
#define netif_ip_addr6(netif, i)  ((const ip_addr_t*)(&((netif)->ip6_addr[i])))
/** @ingroup netif_ip6 */
#define netif_ip6_addr(netif, i)  ((const ip6_addr_t*)ip_2_ip6(&((netif)->ip6_addr[i])))
#define netif_ip6_addr_state(netif, i)  ((netif)->ip6_addr_state[i])
void netif_ip6_addr_set_state(struct netif *netif, s8_t addr_idx, u8_t state);
s8_t netif_get_ip6_addr_match(struct netif *netif, const ip6_addr_t * ip6addr);
void netif_create_ip6_linklocal_address(struct netif *netif,
					u8_t from_mac_48bit);
err_t netif_add_ip6_address(struct netif *netif, const ip6_addr_t * ip6addr,
			    s8_t * chosen_idx);
#define netif_set_ip6_autoconfig_enabled(netif, action) do { if(netif) { (netif)->ip6_autoconfig_enabled = (action); }}while(0)
#define netif_ip6_addr_valid_life(netif, i)  \
    (((netif) != NULL) ? ((netif)->ip6_addr_valid_life[i]) : IP6_ADDR_LIFE_STATIC)
#define netif_ip6_addr_set_valid_life(netif, i, secs) \
    do { if (netif != NULL) { (netif)->ip6_addr_valid_life[i] = (secs); }} while (0)
#define netif_ip6_addr_pref_life(netif, i)  \
    (((netif) != NULL) ? ((netif)->ip6_addr_pref_life[i]) : IP6_ADDR_LIFE_STATIC)
#define netif_ip6_addr_set_pref_life(netif, i, secs) \
    do { if (netif != NULL) { (netif)->ip6_addr_pref_life[i] = (secs); }} while (0)
#define netif_ip6_addr_isstatic(netif, i)  \
    (netif_ip6_addr_valid_life((netif), (i)) == IP6_ADDR_LIFE_STATIC)
#define netif_mtu6(netif) ((netif)->mtu6)

#define NETIF_SET_HINTS(netif, netifhint)  (netif)->hints = (netifhint)
#define NETIF_RESET_HINTS(netif)      (netif)->hints = NULL

struct netif *netif_get_by_index(u8_t idx);

/* Interface indexes always start at 1 per RFC 3493, section 4, num starts at 0 (internal index is 0..254)*/
#define netif_get_index(netif)      ((u8_t)((netif)->num) + 1)
#define NETIF_NO_INDEX              (0)

#ifdef __cplusplus
}
#endif
#endif				/* DPIP_HDR_NETIF_H */
