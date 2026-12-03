/**
 * @file
 * dpIP network interface abstraction
 *
 * @defgroup netif Network interface (NETIF)
 * @ingroup callbackstyle_api
 *
 * @defgroup netif_ip4 IPv4 address handling
 * @ingroup netif
 *
 * @defgroup netif_ip6 IPv6 address handling
 * @ingroup netif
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
 */

#include "dpip/opt.h"

#include <string.h>		/* memset */
#include <stdlib.h>		/* strtoul */
#include <ctype.h>

#include "dpip/ip_addr.h"
#include "dpip/ip6_addr.h"
#include "dpip/netif.h"
#include "dpip/priv/tcp_priv.h"
#include "dpip/etharp.h"
#include "dpip/stats.h"
#include "dpip/sys.h"
#include "dpip/ip.h"
#include "dpip/udp.h"
#include "dpip/raw.h"

#include "dpip/ethernet.h"

#include "dpip/nd6.h"

#define NETIF_STATUS_CALLBACK(n) do{ if (n->status_callback) { (n->status_callback)(n); }}while(0)
#define NETIF_LINK_CALLBACK(n) do{ if (n->link_callback) { (n->link_callback)(n); }}while(0)

__thread struct netif *netif_list;
__thread struct netif *netif_default;

static __thread u8_t netif_num;

static void netif_announce4(struct netif *netif);

static err_t netif_null_output_ip6(struct netif *netif, struct rte_mbuf *p,
				   const ip6_addr_t * ipaddr);
static err_t netif_null_output_ip4(struct netif *netif, struct rte_mbuf *p,
				   const ip4_addr_t * ipaddr);

/* A received frame (Ethernet netifs) or IP packet (the others) into the
   stack; p is consumed. */
err_t netif_input(struct rte_mbuf *p, struct netif *inp)
{
	DPIP_ASSERT("netif_input: invalid mbuf", p != NULL);
	DPIP_ASSERT("netif_input: invalid netif", inp != NULL);

	if (inp->flags & (NETIF_FLAG_ETHARP | NETIF_FLAG_ETHERNET))
		return ethernet_input(p, inp);
	return ip_input(p, inp);
}

struct netif *netif_add_noaddr(struct netif *netif, void *state,
			       netif_init_fn init)
{
	return netif_add(netif, NULL, NULL, NULL, state, init);
}

/* Add a network interface: init (the driver) fills in hwaddr, mtu, flags
   and the output functions.  An IPv6 netif needs a link-local address
   too: netif_create_ip6_linklocal_address() once hwaddr is set. */
struct netif *netif_add(struct netif *netif,
			const ip4_addr_t *ipaddr, const ip4_addr_t *netmask,
			const ip4_addr_t *gw, void *state, netif_init_fn init)
{
	struct netif *n;
	int count = 0;
	s8_t i;


	DPIP_ERROR("netif_add: invalid netif", netif != NULL, return NULL);
	DPIP_ERROR("netif_add: No init function given", init != NULL,
		   return NULL);
	NETIF_FOREACH(n) {
		DPIP_ERROR("netif_add: netif already added", n != netif,
			   return NULL);
		count++;
	}
	DPIP_ERROR("netif_add: 255 netifs already", count < 255, return NULL);

	if (ipaddr == NULL) {
		ipaddr = ip_2_ip4(IP4_ADDR_ANY);
	}
	if (netmask == NULL) {
		netmask = ip_2_ip4(IP4_ADDR_ANY);
	}
	if (gw == NULL) {
		gw = ip_2_ip4(IP4_ADDR_ANY);
	}

	/* reset new interface configuration state */
	ip_addr_set_zero_ip4(&netif->ip_addr);
	ip_addr_set_zero_ip4(&netif->netmask);
	ip_addr_set_zero_ip4(&netif->gw);
	netif->output = netif_null_output_ip4;
	for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
		ip_addr_set_zero_ip6(&netif->ip6_addr[i]);
		netif->ip6_addr_state[i] = IP6_ADDR_INVALID;
		netif->ip6_addr_valid_life[i] = IP6_ADDR_LIFE_STATIC;
		netif->ip6_addr_pref_life[i] = IP6_ADDR_LIFE_STATIC;
}
	netif->output_ip6 = netif_null_output_ip6;
	NETIF_SET_CHECKSUM_CTRL(netif, NETIF_CHECKSUM_ENABLE_ALL);
	netif->mtu = 0;
	netif->flags = 0;
	/* IPv6 address autoconfiguration should be enabled by default */
	netif->ip6_autoconfig_enabled = 1;
	nd6_restart_netif(netif);
	netif->status_callback = NULL;
	netif->link_callback = NULL;
	netif->remove_callback = NULL;
	netif->deinit = NULL;
	netif->vlan_parent = NULL;
	netif->vlan_id = 0;

	/* remember netif specific state information data */
	netif->state = state;
	netif->num = netif_num;

	NETIF_RESET_HINTS(netif);

	netif_set_addr(netif, ipaddr, netmask, gw);

	/* call user specified initialization function for netif */
	if (init(netif) != ERR_OK) {
		return NULL;
	}
	/* Initialize the MTU for IPv6 to the one set by the netif driver.
	   This can be updated later by RA. */
	netif->mtu6 = netif->mtu;

	/* Assign a unique netif number in the range [0..254], so that (num+1) can
	   serve as an interface index that fits in a u8_t.
	   This algorithm is O(n^2), but that should be OK for dpIP.
	 */
	{
		struct netif *netif2;
		do {
			if (netif->num == 255) {
				netif->num = 0;
			}
			for (netif2 = netif_list; netif2 != NULL;
			     netif2 = netif2->next) {
				if (netif2->num == netif->num) {
					netif->num++;
					break;
				}
			}
		} while (netif2 != NULL);
	}
	if (netif->num == 254) {
		netif_num = 0;
	} else {
		netif_num = (u8_t) (netif->num + 1);
	}

	/* add this netif to the list */
	netif->next = netif_list;
	netif_list = netif;

#define IP4_F "%" U16_F ".%" U16_F ".%" U16_F ".%" U16_F
#define IP4_A(a) ip4_addr1_16(a), ip4_addr2_16(a), ip4_addr3_16(a), ip4_addr4_16(a)
	/* one call, one line: --log-timestamp stamps every call */
	DPIP_DEBUGF(NETIF_DEBUG,
		    ("netif: added interface %c%c addr " IP4_F " netmask " IP4_F
		     " gw " IP4_F "\n", netif->name[0], netif->name[1],
		     IP4_A(ipaddr), IP4_A(netmask), IP4_A(gw)));
#undef IP4_F
#undef IP4_A

	return netif;
}

static void
netif_do_ip_addr_changed(const ip_addr_t *old_addr, const ip_addr_t *new_addr)
{
	tcp_netif_ip_addr_changed(old_addr, new_addr);
	udp_netif_ip_addr_changed(old_addr, new_addr);
	raw_netif_ip_addr_changed(old_addr, new_addr);
}

static void
netif_do_set_ipaddr(struct netif *netif, const ip4_addr_t *ipaddr)
{
	/* address is actually being changed? */
	if (ip4_addr_eq(ipaddr, netif_ip4_addr(netif)) == 0) {
		ip_addr_t old_addr, new_addr;
		*ip_2_ip4(&new_addr) = *ipaddr;
		IP_SET_TYPE_VAL(new_addr, IPADDR_TYPE_V4);

		ip_addr_copy(old_addr, *netif_ip_addr4(netif));

		DPIP_DEBUGF(NETIF_DEBUG | DPIP_DBG_STATE,
			    ("netif_set_addr: netif address being changed\n"));
		netif_do_ip_addr_changed(&old_addr, &new_addr);

		/* set new IP address to netif */
		ip4_addr_set(ip_2_ip4(&netif->ip_addr), ipaddr);
		IP_SET_TYPE_VAL(netif->ip_addr, IPADDR_TYPE_V4);

		netif_announce4(netif);

		NETIF_STATUS_CALLBACK(netif);
	}
}

/**
 * @ingroup netif_ip4
 * Change IP address configuration for a network interface (including netmask
 * and default gateway).
 *
 * @param netif the network interface to change
 * @param ipaddr the new IP address
 * @param netmask the new netmask
 * @param gw the new default gateway
 */
void
netif_set_addr(struct netif *netif, const ip4_addr_t *ipaddr,
	       const ip4_addr_t *netmask, const ip4_addr_t *gw)
{
	int remove;

	/* Don't propagate NULL pointer (IPv4 ANY) to subsequent functions */
	if (ipaddr == NULL) {
		ipaddr = IP4_ADDR_ANY4;
	}
	if (netmask == NULL) {
		netmask = IP4_ADDR_ANY4;
	}
	if (gw == NULL) {
		gw = IP4_ADDR_ANY4;
	}

	remove = ip4_addr_isany(ipaddr);
	if (remove) {
		/* when removing an address, we have to remove it *before* changing netmask/gw
		   to ensure that tcp RST segment can be sent correctly */
		netif_do_set_ipaddr(netif, ipaddr);
	}
	ip4_addr_set(ip_2_ip4(&netif->netmask), netmask);
	IP_SET_TYPE_VAL(netif->netmask, IPADDR_TYPE_V4);
	ip4_addr_set(ip_2_ip4(&netif->gw), gw);
	IP_SET_TYPE_VAL(netif->gw, IPADDR_TYPE_V4);
	if (!remove) {
		/* set ipaddr last to ensure netmask/gw have been set when status callback is called */
		netif_do_set_ipaddr(netif, ipaddr);
	}
}

/**
 * @ingroup netif
 * Remove a network interface from the list of dpIP netifs.
 *
 * @param netif the network interface to remove
 */
void netif_remove(struct netif *netif)
{
	int i;

	struct netif *child;

	if (netif == NULL) {
		return;
	}

	/* VLAN sub-interfaces transmit through this one: they go first */
	for (child = netif_list; child != NULL;) {
		if (child->vlan_parent == netif) {
			netif_remove(child);
			child = netif_list;
		} else {
			child = child->next;
		}
	}

	if (!ip4_addr_isany_val(*netif_ip4_addr(netif))) {
		netif_do_ip_addr_changed(netif_ip_addr4(netif), NULL);
	}

	for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
		if (ip6_addr_isvalid(netif_ip6_addr_state(netif, i))) {
			netif_do_ip_addr_changed(netif_ip_addr6(netif, i),
						 NULL);
		}
	}
	if (netif_is_up(netif)) {
		/* set netif down before removing (call callback function) */
		netif_set_down(netif);
	}
	/* a down netif can still have been sent through (a reply goes out
	   the interface the request came in on): what waits on it goes too */
	if (netif->flags & NETIF_FLAG_ETHARP) {
		etharp_cleanup_netif(netif);
	}
	nd6_cleanup_netif(netif);


	/* this netif is default? */
	if (netif_default == netif) {
		/* reset default netif */
		netif_set_default(NULL);
	}
	/*  is it the first netif? */
	if (netif_list == netif) {
		netif_list = netif->next;
	} else {
		/*  look for netif further down the list */
		struct netif *tmp_netif;
		NETIF_FOREACH(tmp_netif) {
			if (tmp_netif->next == netif) {
				tmp_netif->next = netif->next;
				break;
			}
		}
		if (tmp_netif == NULL) {
			return;	/* netif is not on the list */
		}
	}
	if (netif->remove_callback) {
		netif->remove_callback(netif);
	}
	if (netif->deinit) {
		netif->deinit(netif);
	}
	DPIP_DEBUGF(NETIF_DEBUG, ("netif_remove: removed netif\n"));
}

int netif_is_added(const struct netif *netif)
{
	const struct netif *n;

	NETIF_FOREACH(n) {
		if (n == netif)
			return 1;
	}
	return 0;
}

/**
 * @ingroup netif
 * Set a network interface as the default network interface
 * (used to output all packets for which no specific route is found)
 *
 * @param netif the default network interface
 */
void netif_set_default(struct netif *netif)
{
	netif_default = netif;
	DPIP_DEBUGF(NETIF_DEBUG, ("netif: setting default interface %c%c\n",
				  netif ? netif->name[0] : '\'',
				  netif ? netif->name[1] : '\''));
}

/**
 * @ingroup netif
 * Bring an interface up, available for processing
 * traffic.
 */
void netif_set_up(struct netif *netif)
{

	DPIP_ERROR("netif_set_up: invalid netif", netif != NULL, return);

	if (!(netif->flags & NETIF_FLAG_UP)) {
		netif_set_flags(netif, NETIF_FLAG_UP);


		NETIF_STATUS_CALLBACK(netif);

		netif_announce4(netif);
		nd6_restart_netif(netif);
	}
}

/** Gratuitous ARP, on link-up/netif-up or address change */
static void netif_announce4(struct netif *netif)
{
	if (!(netif->flags & NETIF_FLAG_LINK_UP) ||
	    !(netif->flags & NETIF_FLAG_UP)) {
		return;
	}

	if (!ip4_addr_isany_val(*netif_ip4_addr(netif)) &&
	    (netif->flags & NETIF_FLAG_ETHARP)) {
		etharp_gratuitous(netif);
	}
}

/**
 * @ingroup netif
 * Bring an interface down, disabling any traffic processing.
 */
void netif_set_down(struct netif *netif)
{

	DPIP_ERROR("netif_set_down: invalid netif", netif != NULL, return);

	if (netif->flags & NETIF_FLAG_UP) {
		netif_clear_flags(netif, NETIF_FLAG_UP);

		if (netif->flags & NETIF_FLAG_ETHARP) {
			etharp_cleanup_netif(netif);
		}

		nd6_cleanup_netif(netif);

		NETIF_STATUS_CALLBACK(netif);
	}
}

/**
 * @ingroup netif
 * Set callback to be called when interface is brought up/down or address is changed while up
 */
void
netif_set_status_callback(struct netif *netif,
			  netif_status_callback_fn status_callback)
{

	if (netif) {
		netif->status_callback = status_callback;
	}
}

/**
 * @ingroup netif
 * Set callback to be called when the interface has been removed
 */
void
netif_set_remove_callback(struct netif *netif,
			  netif_status_callback_fn remove_callback)
{

	if (netif) {
		netif->remove_callback = remove_callback;
	}
}

/**
 * @ingroup netif
 * Called by a driver when its link goes up
 */
void netif_set_link_up(struct netif *netif)
{

	DPIP_ERROR("netif_set_link_up: invalid netif", netif != NULL, return);

	if (!(netif->flags & NETIF_FLAG_LINK_UP)) {
		netif_set_flags(netif, NETIF_FLAG_LINK_UP);

		netif_announce4(netif);
		nd6_restart_netif(netif);

		NETIF_LINK_CALLBACK(netif);
	}
}

/**
 * @ingroup netif
 * Called by a driver when its link goes down
 */
void netif_set_link_down(struct netif *netif)
{

	DPIP_ERROR("netif_set_link_down: invalid netif", netif != NULL, return);

	if (netif->flags & NETIF_FLAG_LINK_UP) {
		netif_clear_flags(netif, NETIF_FLAG_LINK_UP);

		netif->mtu6 = netif->mtu;

		NETIF_LINK_CALLBACK(netif);
	}
}

/**
 * @ingroup netif
 * Set callback to be called when link is brought up/down
 */
void
netif_set_link_callback(struct netif *netif,
			netif_status_callback_fn link_callback)
{

	if (netif) {
		netif->link_callback = link_callback;
	}
}

/**
 * @ingroup netif_ip6
 * Change the state of an IPv6 address of a network interface
 * (INVALID, TEMPTATIVE, PREFERRED, DEPRECATED, where TEMPTATIVE
 * includes the number of checks done, see ip6_addr.h)
 *
 * @param netif the network interface to change
 * @param addr_idx index of the IPv6 address
 * @param state the new IPv6 address state
 */
void netif_ip6_addr_set_state(struct netif *netif, s8_t addr_idx, u8_t state)
{
	u8_t old_state;
	DPIP_ASSERT("netif != NULL", netif != NULL);
	DPIP_ASSERT("invalid index", addr_idx >= 0 && addr_idx < DPIP_IPV6_NUM_ADDRESSES);

	old_state = netif_ip6_addr_state(netif, addr_idx);
	/* state is actually being changed? */
	if (old_state != state) {
		u8_t old_valid = old_state & IP6_ADDR_VALID;
		u8_t new_valid = state & IP6_ADDR_VALID;
		DPIP_DEBUGF(NETIF_DEBUG | DPIP_DBG_STATE,
			    ("netif_ip6_addr_set_state: netif address state being changed\n"));

		if (old_valid && !new_valid) {
			/* address about to be removed by setting invalid */
			netif_do_ip_addr_changed(netif_ip_addr6
						 (netif, addr_idx), NULL);
		}
		netif->ip6_addr_state[addr_idx] = state;

		if ((old_state & ~IP6_ADDR_TENTATIVE_COUNT_MASK) !=
		    (state & ~IP6_ADDR_TENTATIVE_COUNT_MASK)) {
			/* address state has changed -> call the callback function */
			NETIF_STATUS_CALLBACK(netif);
		}
	}
	DPIP_DEBUGF(NETIF_DEBUG | DPIP_DBG_TRACE | DPIP_DBG_STATE,
		    ("netif: IPv6 address %d of interface %c%c set to %s/0x%"
		     X8_F "\n", addr_idx, netif->name[0], netif->name[1],
		     ip6addr_ntoa(netif_ip6_addr(netif, addr_idx)),
		     netif_ip6_addr_state(netif, addr_idx)));
}

/**
 * Checks if a specific local address is present on the netif and returns its
 * index. Depending on its state, it may or may not be assigned to the
 * interface (as per RFC terminology).
 *
 * The given address may or may not be zoned (i.e., have a zone index other
 * than IP6_NO_ZONE). If the address is zoned, it must have the correct zone
 * for the given netif, or no match will be found.
 *
 * @param netif the netif to check
 * @param ip6addr the IPv6 address to find
 * @return >= 0: address found, this is its index
 *         -1: address not found on this netif
 */
s8_t netif_get_ip6_addr_match(struct netif *netif, const ip6_addr_t *ip6addr)
{
	s8_t i;

	DPIP_ASSERT("netif_get_ip6_addr_match: invalid netif", netif != NULL);
	DPIP_ASSERT("netif_get_ip6_addr_match: invalid ip6addr",
		    ip6addr != NULL);

	if (ip6_addr_has_zone(ip6addr) && !ip6_addr_test_zone(ip6addr, netif)) {
		return -1;	/* wrong zone, no match */
	}


	for (i = 0; i < DPIP_IPV6_NUM_ADDRESSES; i++) {
		if (!ip6_addr_isinvalid(netif_ip6_addr_state(netif, i)) &&
		    ip6_addr_zoneless_eq(netif_ip6_addr(netif, i), ip6addr)) {
			return i;
		}
	}
	return -1;
}

/**
 * @ingroup netif_ip6
 * Create a link-local IPv6 address on a netif (stored in slot 0)
 *
 * @param netif the netif to create the address on
 * @param from_mac_48bit if != 0, assume hwadr is a 48-bit MAC address (std conversion)
 *                       if == 0, use hwaddr directly as interface ID
 */
void
netif_create_ip6_linklocal_address(struct netif *netif, u8_t from_mac_48bit)
{
	u8_t i, addr_index;

	DPIP_ASSERT("netif_create_ip6_linklocal_address: invalid netif",
		    netif != NULL);

	/* Link-local prefix. */
	ip_2_ip6(&netif->ip6_addr[0])->addr[0] = RTE_BE32(0xfe800000ul);
	ip_2_ip6(&netif->ip6_addr[0])->addr[1] = 0;

	/* Generate interface ID. */
	if (from_mac_48bit) {
		/* Assume hwaddr is a 48-bit IEEE 802 MAC. Convert to EUI-64 address. Complement Group bit. */
		ip_2_ip6(&netif->ip6_addr[0])->addr[2] =
		    rte_cpu_to_be_32((((u32_t) (netif->hwaddr[0] ^ 0x02)) << 24) |
			       ((u32_t) (netif->hwaddr[1]) << 16) |
			       ((u32_t) (netif->hwaddr[2]) << 8) | (0xff));
		ip_2_ip6(&netif->ip6_addr[0])->addr[3] =
		    rte_cpu_to_be_32((u32_t) (0xfeul << 24) |
			       ((u32_t) (netif->hwaddr[3]) << 16) |
			       ((u32_t) (netif->hwaddr[4]) << 8) | (netif->
								    hwaddr[5]));
	} else {
		/* Use hwaddr directly as interface ID. */
		ip_2_ip6(&netif->ip6_addr[0])->addr[2] = 0;
		ip_2_ip6(&netif->ip6_addr[0])->addr[3] = 0;

		addr_index = 3;
		for (i = 0; (i < 8) && (i < netif->hwaddr_len); i++) {
			if (i == 4) {
				addr_index--;
			}
			ip_2_ip6(&netif->ip6_addr[0])->addr[addr_index] |=
			    rte_cpu_to_be_32(((u32_t)
					(netif->
					 hwaddr[netif->hwaddr_len - i -
						1])) << (8 * (i & 0x03)));
		}
	}

	/* Set a link-local zone. Even though the zone is implied by the owning
	 * netif, setting the zone anyway has two important conceptual advantages:
	 * 1) it avoids the need for a ton of exceptions in internal code, allowing
	 *    e.g. ip6_addr_eq() to be used on local addresses;
	 * 2) the properly zoned address is visible externally, e.g. when any outside
	 *    code enumerates available addresses or uses one to bind a socket.
	 * Any external code unaware of address scoping is likely to just ignore the
	 * zone field, so this should not create any compatibility problems. */
	ip6_addr_assign_zone(ip_2_ip6(&netif->ip6_addr[0]), IP6_UNICAST, netif);

	/* Set address state. */
	/* Will perform duplicate address detection (DAD). */
	netif_ip6_addr_set_state(netif, 0, IP6_ADDR_TENTATIVE);
}

/**
 * @ingroup netif_ip6
 * This function allows for the easy addition of a new IPv6 address to an interface.
 * It takes care of finding an empty slot and then sets the address preferred,
 * without DAD (as `ip addr add ... nodad`).  An address the netif has already,
 * autoconfigured or not, is left as it is: its state and lifetimes stay.
 *
 * @param netif netif to add the address on
 * @param ip6addr address to add
 * @param chosen_idx if != NULL, the chosen IPv6 address index will be stored here
 */
err_t
netif_add_ip6_address(struct netif *netif, const ip6_addr_t *ip6addr,
		      s8_t *chosen_idx)
{
	s8_t i;

	DPIP_ASSERT("netif_add_ip6_address: invalid netif", netif != NULL);
	DPIP_ASSERT("netif_add_ip6_address: invalid ip6addr", ip6addr != NULL);

	i = netif_get_ip6_addr_match(netif, ip6addr);
	if (i >= 0) {
		/* Address already added */
		if (chosen_idx != NULL) {
			*chosen_idx = i;
		}
		return ERR_OK;
	}

	/* Find a free slot. The first one is reserved for link-local addresses. */
	for (i = ip6_addr_islinklocal(ip6addr) ? 0 : 1;
	     i < DPIP_IPV6_NUM_ADDRESSES; i++) {
		if (ip6_addr_isinvalid(netif_ip6_addr_state(netif, i))) {
			ip_addr_copy_from_ip6(netif->ip6_addr[i], *ip6addr);
			ip6_addr_assign_zone(ip_2_ip6(&netif->ip6_addr[i]),
					     IP6_UNICAST, netif);
			/* static, whatever lifetimes an earlier SLAAC address
			   left in this slot */
			netif->ip6_addr_valid_life[i] = IP6_ADDR_LIFE_STATIC;
			netif->ip6_addr_pref_life[i] = IP6_ADDR_LIFE_STATIC;
			netif_ip6_addr_set_state(netif, i, IP6_ADDR_PREFERRED);
			if (chosen_idx != NULL) {
				*chosen_idx = i;
			}
			return ERR_OK;
		}
	}

	if (chosen_idx != NULL) {
		*chosen_idx = -1;
	}
	return ERR_VAL;
}

/** Dummy IPv6 output function for netifs not supporting IPv6
 */
static err_t
netif_null_output_ip6(struct netif *netif, struct rte_mbuf *p,
		      const ip6_addr_t *ipaddr)
{
	DPIP_UNUSED_ARG(netif);
	DPIP_UNUSED_ARG(p);
	DPIP_UNUSED_ARG(ipaddr);

	return ERR_IF;
}

/** Dummy IPv4 output function for netifs not supporting IPv4
 */
static err_t
netif_null_output_ip4(struct netif *netif, struct rte_mbuf *p,
		      const ip4_addr_t *ipaddr)
{
	DPIP_UNUSED_ARG(netif);
	DPIP_UNUSED_ARG(p);
	DPIP_UNUSED_ARG(ipaddr);

	return ERR_IF;
}

/**
* @ingroup netif
* Return the interface for the netif index
*
* @param idx index of netif to find
*/
struct netif *netif_get_by_index(u8_t idx)
{
	struct netif *netif;

	if (idx != NETIF_NO_INDEX) {
		NETIF_FOREACH(netif) {
			if (idx == netif_get_index(netif)) {
				return netif;	/* found! */
			}
		}
	}

	return NULL;
}

/**
 * @ingroup netif
 * Find a network interface by searching for its name
 *
 * @param name the name of the netif (like netif->name) plus concatenated number
 * in ascii representation (e.g. 'en0')
 */
struct netif *netif_find(const char *name)
{
	struct netif *netif;
	unsigned long num;
	char *end;

	if (name == NULL) {
		return NULL;
	}

	if (strlen(name) < 3 || !isdigit((unsigned char)name[2])) {
		return NULL;
	}
	num = strtoul(&name[2], &end, 10);
	if (*end != '\0') {
		return NULL;
	}

	NETIF_FOREACH(netif) {
		if (num == netif->num &&
		    name[0] == netif->name[0] && name[1] == netif->name[1]) {
			DPIP_DEBUGF(NETIF_DEBUG,
				    ("netif_find: found %c%c\n", name[0],
				     name[1]));
			return netif;
		}
	}
	DPIP_DEBUGF(NETIF_DEBUG,
		    ("netif_find: didn't find %c%c\n", name[0], name[1]));
	return NULL;
}

static err_t vlan_netif_init(struct netif *netif)
{
	struct netif *parent = netif->state;

	netif->state = NULL;
	/* the parent's link: its MAC, whatever an earlier use left here */
	memcpy(netif->hwaddr, parent->hwaddr, parent->hwaddr_len);
	netif->hwaddr_len = parent->hwaddr_len;
	netif->mtu = parent->mtu;	/* netif_add() copies it to mtu6 */
	netif->flags = parent->flags & (NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP |
					NETIF_FLAG_ETHERNET);
	netif->chksum_flags = parent->chksum_flags;	/* same device */
	netif->output = etharp_output;
	netif->output_ip6 = ethip6_output;
	netif->name[0] = 'v';
	netif->name[1] = 'l';
	return ERR_OK;
}

struct netif *netif_add_vlan(struct netif *netif, struct netif *parent, u16_t vid)
{
	DPIP_ERROR("netif_add_vlan: no parent", parent != NULL, return NULL);
	DPIP_ERROR("netif_add_vlan: the parent must be an Ethernet netif with a "
		   "driver (not itself a VLAN)",
		   parent->vlan_parent == NULL && parent->linkoutput != NULL &&
		   (parent->flags & NETIF_FLAG_ETHARP), return NULL);
	DPIP_ERROR("netif_add_vlan: invalid VLAN id", vid > 0 && vid < 4095,
		   return NULL);
	DPIP_ERROR("netif_add_vlan: VLAN id taken",
		   netif_find_vlan(parent, vid) == NULL, return NULL);
	if (netif_add_noaddr(netif, parent, vlan_netif_init) == NULL)
		return NULL;
	netif->vlan_parent = parent;
	netif->vlan_id = vid;
	return netif;
}

struct netif *netif_find_vlan(const struct netif *parent, u16_t vid)
{
	struct netif *n;

	NETIF_FOREACH(n) {
		if (n->vlan_parent == parent && n->vlan_id == vid)
			return n;
	}
	return NULL;
}
