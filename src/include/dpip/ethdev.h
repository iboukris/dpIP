/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 */

#ifndef DPIP_HDR_ETHDEV_H
#define DPIP_HDR_ETHDEV_H

#include "dpip/netif.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Frames received per netif_ethdev_poll(). */
#define DPIP_ETHDEV_BURST 64

/*
 * A netif driving one RX/TX queue pair of a DPDK port.  The port must be
 * configured with its queues set up, with RTE_ETH_TX_OFFLOAD_MULTI_SEGS
 * when the PMD offers it (the stack transmits mbuf chains) and without
 * MBUF_FAST_FREE (it shares mbufs by reference count), on the port or the
 * TX queue.  The MAC address and MTU are read from it, and the IPv4, TCP
 * and UDP checksums its port or TX queue offloads enable are left to it
 * (RX checksum verdicts are used whenever the PMD gives them).  All-multicast
 * reception is turned on: there is no MLD to join the solicited-node groups
 * IPv6 neighbor discovery arrives on.
 * What the stack transmits is buffered and goes out at the end of each
 * poll, so the poll loop is the whole driver:
 *
 *	netif_add_ethdev(&netif, port, queue);
 *	...
 *	for (;;) {
 *		netif_ethdev_poll(&netif);
 *		sys_check_timeouts();
 *	}
 *
 * The netif's state and deinit belong to the driver; netif_remove() (or
 * dpip_fini()) releases what it allocated.  Returns netif, or NULL when the
 * port cannot be queried, its offloads break these rules, or memory is short.
 */
struct netif *netif_add_ethdev(struct netif *netif, uint16_t port_id,
			       uint16_t queue_id);

/* Receive a burst into the stack (ethernet_input()), then transmit what is
   buffered.  Returns the number of frames received.  A callback may
   netif_remove() this netif: the poll then drops the rest of the burst. */
unsigned netif_ethdev_poll(struct netif *netif);

/* Transmit what is buffered now. */
void netif_ethdev_flush(struct netif *netif);

#ifdef __cplusplus
}
#endif
#endif /* DPIP_HDR_ETHDEV_H */
