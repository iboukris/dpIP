/**
 * @file
 * Ethernet common functions
 *
 * @defgroup ethernet Ethernet
 * @ingroup callbackstyle_api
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

#include "dpip/ethernet.h"
#include "dpip/stats.h"
#include "dpip/etharp.h"
#include "dpip/ip.h"

#include <string.h>


const struct eth_addr ethbroadcast = { {0xff, 0xff, 0xff, 0xff, 0xff, 0xff} };
const struct eth_addr ethzero = { {0, 0, 0, 0, 0, 0} };

__thread u8_t ethernet_rx_broadcast;

err_t ethernet_input(struct rte_mbuf *p, struct netif *netif)
{
	struct eth_hdr *ethhdr;
	u16_t type;

	LINK_STATS_INC(link.recv);
	if (rte_pktmbuf_data_len(p) <= SIZEOF_ETH_HDR) {
		/* a packet with only an ethernet header (or less) is not valid for us */
		ETHARP_STATS_INC(etharp.proterr);
		ETHARP_STATS_INC(etharp.drop);
		goto free_and_return;
	}

	/* points to packet payload, which starts with an Ethernet header */
	ethhdr = rte_pktmbuf_mtod(p, struct eth_hdr *);
	DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
		    ("ethernet_input: dest:%" X8_F ":%" X8_F ":%" X8_F ":%" X8_F
		     ":%" X8_F ":%" X8_F ", src:%" X8_F ":%" X8_F ":%" X8_F ":%"
		     X8_F ":%" X8_F ":%" X8_F ", type:%" X16_F "\n",
		     (unsigned char)ethhdr->dst_addr.addr_bytes[0],
		     (unsigned char)ethhdr->dst_addr.addr_bytes[1],
		     (unsigned char)ethhdr->dst_addr.addr_bytes[2],
		     (unsigned char)ethhdr->dst_addr.addr_bytes[3],
		     (unsigned char)ethhdr->dst_addr.addr_bytes[4],
		     (unsigned char)ethhdr->dst_addr.addr_bytes[5],
		     (unsigned char)ethhdr->src_addr.addr_bytes[0],
		     (unsigned char)ethhdr->src_addr.addr_bytes[1],
		     (unsigned char)ethhdr->src_addr.addr_bytes[2],
		     (unsigned char)ethhdr->src_addr.addr_bytes[3],
		     (unsigned char)ethhdr->src_addr.addr_bytes[4],
		     (unsigned char)ethhdr->src_addr.addr_bytes[5],
		     rte_cpu_to_be_16(ethhdr->ether_type)));

	type = ethhdr->ether_type;
	ethernet_rx_broadcast = rte_is_multicast_ether_addr(&ethhdr->dst_addr);

	/* 802.1Q: a tagged frame (or one the NIC already stripped) goes to
	   the VLAN sub-interface with that id; nobody there, drop it.  VID 0
	   only carries a priority: the frame is the parent's. */
	if (type == RTE_BE16(ETHTYPE_VLAN) || (p->ol_flags & RTE_MBUF_F_RX_VLAN_STRIPPED)) {
		u16_t vid;

		if (!(p->ol_flags & RTE_MBUF_F_RX_VLAN_STRIPPED)) {
			if (rte_pktmbuf_data_len(p) <= SIZEOF_ETH_HDR + SIZEOF_VLAN_HDR)
				goto free_and_return;
			rte_vlan_strip(p);
			ethhdr = rte_pktmbuf_mtod(p, struct eth_hdr *);
			type = ethhdr->ether_type;
		}
		vid = p->vlan_tci & 0x0fff;
		if (vid != 0)
			netif = netif_find_vlan(netif, vid);
		if (netif == NULL) {
			LINK_STATS_INC(link.drop);
			goto free_and_return;
		}
	} else if (netif->vlan_id != 0) {
		goto free_and_return;	/* untagged frame handed to a VLAN netif */
	}
	/* another host's frame (the port may be promiscuous): neither ours
	   to take nor to forward */
	if (!ethernet_rx_broadcast &&
	    memcmp(&ethhdr->dst_addr, netif->hwaddr, ETH_HWADDR_LEN) != 0) {
		LINK_STATS_INC(link.drop);
		goto free_and_return;
	}
	p->port = netif_get_index(netif);
	rte_pktmbuf_adj(p, SIZEOF_ETH_HDR);	/* cannot fail: data_len checked above */

	switch (type) {
	case RTE_BE16(ETHTYPE_IP):
		if (!(netif->flags & NETIF_FLAG_ETHARP))
			goto free_and_return;
		ip4_input(p, netif);
		break;

	case RTE_BE16(ETHTYPE_ARP):
		if (!(netif->flags & NETIF_FLAG_ETHARP))
			goto free_and_return;
		etharp_input(p, netif);
		break;

	case RTE_BE16(ETHTYPE_IPV6):
		ip6_input(p, netif);
		break;

	default:
		ETHARP_STATS_INC(etharp.proterr);
		ETHARP_STATS_INC(etharp.drop);
		goto free_and_return;
	}

	/* This means the pbuf is freed or consumed,
	   so the caller doesn't have to free it again */
	ethernet_rx_broadcast = 0;
	return ERR_OK;

 free_and_return:
	ethernet_rx_broadcast = 0;
	rte_pktmbuf_free(p);
	return ERR_OK;
}

/**
 * @ingroup ethernet
 * Send an ethernet packet on the network using netif->linkoutput().
 * The ethernet header is filled in before sending.
 *
 * @param netif the dpIP network interface on which to send the packet
 * @param p the packet to send
 * @param src the source MAC address to be copied into the ethernet header
 * @param dst the destination MAC address to be copied into the ethernet header
 * @param eth_type ethernet type (@ref dpip_ieee_eth_type)
 * @return ERR_OK if the packet was sent, any other err_t on failure
 */
err_t
ethernet_output(struct netif *netif, struct rte_mbuf *p,
		const struct eth_addr *src, const struct eth_addr *dst,
		u16_t eth_type)
{
	struct eth_hdr *ethhdr;
	u16_t eth_type_be = rte_cpu_to_be_16(eth_type);

	if (netif->vlan_id != 0) {
		struct rte_vlan_hdr *vh;

		if (rte_pktmbuf_prepend(p, SIZEOF_ETH_HDR + SIZEOF_VLAN_HDR) == NULL)
			goto pbuf_header_failed;
		vh = rte_pktmbuf_mtod_offset(p, struct rte_vlan_hdr *, SIZEOF_ETH_HDR);
		vh->vlan_tci = rte_cpu_to_be_16(netif->vlan_id);
		vh->eth_proto = eth_type_be;
		eth_type_be = RTE_BE16(ETHTYPE_VLAN);
	} else if (rte_pktmbuf_prepend(p, SIZEOF_ETH_HDR) == NULL) {
		goto pbuf_header_failed;
	}

	ethhdr = rte_pktmbuf_mtod(p, struct eth_hdr *);
	ethhdr->ether_type = eth_type_be;
	memcpy(&ethhdr->dst_addr, dst, ETH_HWADDR_LEN);
	memcpy(&ethhdr->src_addr, src, ETH_HWADDR_LEN);

	DPIP_ASSERT("netif->hwaddr_len must be 6 for ethernet_output!",
		    (netif->hwaddr_len == ETH_HWADDR_LEN));
	DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE,
		    ("ethernet_output: sending packet %p\n", (void *)p));

	p->l2_len = netif->vlan_id != 0 ? SIZEOF_ETH_HDR + SIZEOF_VLAN_HDR
					 : SIZEOF_ETH_HDR;	/* for offloads */
	/* a VLAN sub-interface has no driver of its own */
	if (netif->vlan_parent != NULL)
		netif = netif->vlan_parent;
	LINK_STATS_INC(link.xmit);
	return netif->linkoutput(netif, p);

 pbuf_header_failed:
	DPIP_DEBUGF(ETHARP_DEBUG | DPIP_DBG_TRACE | DPIP_DBG_LEVEL_SERIOUS,
		    ("ethernet_output: could not allocate room for header.\n"));
	LINK_STATS_INC(link.lenerr);
	return ERR_BUF;
}
