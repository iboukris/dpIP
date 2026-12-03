/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * Copyright (c) 2025 Isaac Boukris
 *
 * Compile-time configuration.  Everything here is a tunable with a sane
 * server default; feature selection is fixed (IPv4+IPv6, ARP/ND, ICMP,
 * UDP).
 */

#ifndef DPIP_HDR_OPT_H
#define DPIP_HDR_OPT_H

#include "dpip/arch.h"

/* ---- ARP ------------------------------------------------------------- */

/* At most NETIF_ADDR_IDX_MAX (127), what the per-pcb hint holds; so are
   the ND6 neighbor and destination tables. */
#define ARP_TABLE_SIZE                  64
/* Seconds a dynamic entry stays valid. */
#define ARP_MAXAGE                      300
/* Packets queued per entry while it resolves. */
#define ARP_QUEUE_LEN                   8

/* ---- IP -------------------------------------------------------------- */

/* ICMP/ICMPv6 error messages originated per second, per instance (token
   bucket, burst of the same size): RFC 4443 2.4(f), RFC 1812 4.3.2.8. */
#define ICMP_ERROR_RATE                 100
#define IP_DEFAULT_TTL                  255

/* ---- IPv6 / ND6 ------------------------------------------------------ */

#define DPIP_IPV6_NUM_ADDRESSES         3
#define DPIP_IPV6_DUP_DETECT_ATTEMPTS   1
#define DPIP_ICMP6_HL                   255
/* Packets queued for all neighbors together while they resolve. */
#define MEMP_NUM_ND6_QUEUE              20
#define DPIP_ND6_NUM_NEIGHBORS          64
#define DPIP_ND6_NUM_DESTINATIONS       64
#define DPIP_ND6_NUM_PREFIXES           5
#define DPIP_ND6_NUM_ROUTERS            3
#define DPIP_ND6_MAX_MULTICAST_SOLICIT  3
#define DPIP_ND6_REACHABLE_TIME         30000	/* ms */
#define DPIP_ND6_DELAY_FIRST_PROBE_TIME 5000	/* ms */
/* A path MTU lowered by a Packet Too Big goes back to the link's after
   this long (RFC 8201 5.3: at least 5 minutes, 10 recommended), so one
   forged message does not pin a destination at 1280 for good. */
#define DPIP_ND6_PMTU_INCREASE_TIME     600000	/* ms */

/* ---- debug output ---------------------------------------------------- */

/* Per-module compile-time switches for DPIP_DEBUGF().  Output is only
   produced when the "dpip" rte_log type is at DEBUG level.  Per-packet
   chatter (input/output tracing) is off by default; state changes and
   errors are on. */
#define ETHARP_DEBUG     DPIP_DBG_OFF
#define NETIF_DEBUG      DPIP_DBG_ON
#define PBUF_DEBUG       DPIP_DBG_OFF
#define ICMP_DEBUG       DPIP_DBG_OFF
#define IP_DEBUG         DPIP_DBG_OFF
#define UDP_DEBUG        DPIP_DBG_OFF
#define IP6_DEBUG        DPIP_DBG_OFF

#include "dpip/debug.h"

#endif /* DPIP_HDR_OPT_H */
