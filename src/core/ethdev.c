/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 */

/* rte_eth_dev_conf_get() is still experimental in DPDK 24.11 */
#define ALLOW_EXPERIMENTAL_API

#include "dpip/opt.h"
#include "dpip/ethdev.h"
#include "dpip/ethernet.h"
#include "dpip/etharp.h"
#include "dpip/nd6.h"
#include "dpip/debug.h"

#include <string.h>

#include <rte_ethdev.h>
#include <rte_malloc.h>

struct ethdev_state {
	uint16_t port_id;
	uint16_t queue_id;
	struct rte_eth_dev_tx_buffer *tx_buffer;
};

static err_t ethdev_linkoutput(struct netif *netif, struct rte_mbuf *p)
{
	struct ethdev_state *st = netif->state;

	/* The stack keeps its own reference (TCP retransmits from the same
	   mbufs); this one is the PMD's, dropped when the frame is sent or
	   when the buffer's error callback discards it. */
	rte_pktmbuf_refcnt_update(p, 1);
	rte_eth_tx_buffer(st->port_id, st->queue_id, st->tx_buffer, p);
	return ERR_OK;
}

static void ethdev_removed(struct netif *netif)
{
	struct ethdev_state *st = netif->state;

	rte_eth_tx_buffer_flush(st->port_id, st->queue_id, st->tx_buffer);
	rte_free(st->tx_buffer);
	rte_free(st);
	netif->state = NULL;
}

static err_t ethdev_netif_init(struct netif *netif)
{
	struct ethdev_state *st = netif->state;
	struct rte_ether_addr mac;
	struct rte_eth_conf conf;
	struct rte_eth_dev_info info;
	struct rte_eth_txq_info qinfo;
	uint64_t tx;
	uint16_t mtu;

	if (rte_eth_macaddr_get(st->port_id, &mac) != 0 ||
	    rte_eth_dev_get_mtu(st->port_id, &mtu) != 0 ||
	    rte_eth_dev_conf_get(st->port_id, &conf) != 0 ||
	    rte_eth_dev_info_get(st->port_id, &info) != 0)
		return ERR_IF;
	tx = conf.txmode.offloads;
	/* offloads enabled for this queue alone are not in the port's conf */
	if (rte_eth_tx_queue_info_get(st->port_id, st->queue_id, &qinfo) == 0)
		tx |= qinfo.conf.offloads;
	if (tx & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE) {
		DPIP_LOG(ERR, "port %u: MBUF_FAST_FREE cannot work with the "
			 "stack's shared mbufs\n", st->port_id);
		return ERR_IF;
	}
	if (!(tx & RTE_ETH_TX_OFFLOAD_MULTI_SEGS)) {
		if (info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MULTI_SEGS) {
			DPIP_LOG(ERR, "port %u: MULTI_SEGS tx offload not "
				 "enabled\n", st->port_id);
			return ERR_IF;
		}
		DPIP_LOG(WARNING, "port %u: no MULTI_SEGS tx offload, chained "
			 "packets may be truncated\n", st->port_id);
	}
	/* checksums the port was configured to compute are left to it (the
	   receive side needs nothing: the PMD's verdict is in ol_flags) */
	if (tx & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM)
		netif->chksum_flags &= ~NETIF_CHECKSUM_GEN_IP;
	if (tx & RTE_ETH_TX_OFFLOAD_TCP_CKSUM)
		netif->chksum_flags &= ~NETIF_CHECKSUM_GEN_TCP;
	if (tx & RTE_ETH_TX_OFFLOAD_UDP_CKSUM)
		netif->chksum_flags &= ~NETIF_CHECKSUM_GEN_UDP;
	/* no MLD: the solicited-node groups ND6 uses are never joined */
	if (rte_eth_allmulticast_enable(st->port_id) != 0)
		DPIP_LOG(WARNING, "port %u: cannot enable all-multicast, IPv6 "
			 "neighbors may fail to resolve this host\n", st->port_id);

	memcpy(netif->hwaddr, mac.addr_bytes, RTE_ETHER_ADDR_LEN);
	netif->hwaddr_len = RTE_ETHER_ADDR_LEN;
	netif->mtu = mtu;
	netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP |
		       NETIF_FLAG_ETHERNET;
	netif->output = etharp_output;
	netif->output_ip6 = ethip6_output;
	netif->linkoutput = ethdev_linkoutput;
	netif->deinit = ethdev_removed;
	netif->name[0] = 'e';
	netif->name[1] = 'd';
	return ERR_OK;
}

struct netif *netif_add_ethdev(struct netif *netif, uint16_t port_id,
			       uint16_t queue_id)
{
	int socket = rte_eth_dev_socket_id(port_id);
	struct ethdev_state *st;

	if (socket < 0)
		socket = SOCKET_ID_ANY;
	st = rte_zmalloc_socket("dpip_ethdev", sizeof(*st), 0, socket);
	if (st == NULL)
		return NULL;
	st->port_id = port_id;
	st->queue_id = queue_id;
	st->tx_buffer = rte_zmalloc_socket("dpip_ethdev_tx",
					   RTE_ETH_TX_BUFFER_SIZE(DPIP_ETHDEV_BURST),
					   0, socket);
	if (st->tx_buffer == NULL ||
	    rte_eth_tx_buffer_init(st->tx_buffer, DPIP_ETHDEV_BURST) != 0)
		goto fail;
	rte_eth_tx_buffer_set_err_callback(st->tx_buffer,
					   rte_eth_tx_buffer_count_callback,
					   &dpip_stats.link.drop);
	if (netif_add_noaddr(netif, st, ethdev_netif_init) == NULL)
		goto fail;
	return netif;
fail:
	rte_free(st->tx_buffer);
	rte_free(st);
	return NULL;
}

unsigned netif_ethdev_poll(struct netif *netif)
{
	struct ethdev_state *st = netif->state;
	struct rte_mbuf *rx[DPIP_ETHDEV_BURST];
	uint16_t i, n;

	n = rte_eth_rx_burst(st->port_id, st->queue_id, rx, DPIP_ETHDEV_BURST);
	for (i = 0; i < n; i++) {
		ethernet_input(rx[i], netif);
		/* a callback removed the netif: deinit flushed and freed st */
		if (netif->state != st) {
			rte_pktmbuf_free_bulk(&rx[i + 1], n - i - 1);
			return n;
		}
	}
	rte_eth_tx_buffer_flush(st->port_id, st->queue_id, st->tx_buffer);
	return n;
}

void netif_ethdev_flush(struct netif *netif)
{
	struct ethdev_state *st = netif->state;

	rte_eth_tx_buffer_flush(st->port_id, st->queue_id, st->tx_buffer);
}
