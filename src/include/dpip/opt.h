/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * Copyright (c) 2025 Isaac Boukris
 *
 * Compile-time configuration.  Everything here is a tunable with a sane
 * server default; feature selection is fixed (IPv4+IPv6, ARP/ND, ICMP,
 * TCP with SACK/timestamps/window scaling, UDP, RAW).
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
/* Packets queued per entry while it resolves: every fragment of a
   datagram (RTE_LIBRTE_IP_FRAG_MAX_FRAG). */
#define ARP_QUEUE_LEN                   8

/* ---- IP -------------------------------------------------------------- */

/* Reassembly: partial datagrams kept (each up to 8 fragments) and for how long. */
#define IP_REASS_MAX_ENTRIES            256
#define IP_REASS_MAXAGE                 15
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

/* ---- TCP ------------------------------------------------------------- */

/* Receive window, announced scaled by 2^TCP_RCV_SCALE (RFC 7323) to peers
   that scale too (64 KB to those that do not): up to 0xFFFF << scale.  A
   window caps a connection at window/RTT: 256 KB is 256 MB/s at 1 ms.
   Nothing is preallocated per connection; the window is what a reader
   that falls behind, or out-of-order data, can hold. */
#define TCP_WND                         (256 * 1024)
#define TCP_RCV_SCALE                   4
#define DPIP_TCP_MSS                    1460
/* Send buffer per connection, and the segments it may take: enough for a
   peer with the default MSS of 536 (lwIP's factor of 4). */
#define TCP_SND_BUF                     (256 * 1024)
#define TCP_SND_QUEUELEN                ((4 * TCP_SND_BUF + DPIP_TCP_MSS - 1) / DPIP_TCP_MSS)
/* Out-of-order data a connection may hold, in mbufs (a window's worth of
   MSS-sized segments, not of one-byte ones); none is kept while the mbuf
   pool it came from is below 1/8 free. */
#define TCP_OOSEQ_MAX_MBUFS             256
/* Send a window update when the window grew by at least this much. */
#define TCP_WND_UPDATE_THRESHOLD        RTE_MIN((TCP_WND / 4), (DPIP_TCP_MSS * 4))
/* Active and TIME-WAIT connections are found by 4-tuple in an rte_hash of
   this many entries per instance; beyond it the lists are walked. */
#define TCP_PCB_HASH_ENTRIES            16384
/* Half-open (SYN-received) connections at most; past that the oldest one
   is recycled for a new SYN, so a flood cannot take every control block
   from the established connections. */
#define TCP_SYN_RCVD_MAX                1024
#define TCP_MAXRTX                      12
/* SYN retransmissions, with exponential backoff from 3 s: 6 of them keep
   trying for about 190 s (RFC 9293 MUST-23: at least 3 minutes). */
#define TCP_SYNMAXRTX                   6
#define DPIP_TCP_RTO_TIME               3000	/* ms, initial RTO */
#define TCP_RTO_MIN_MS                  1000	/* RFC 6298 2.4 */
/* Initial window (RFC 6928): this many segments, at most 1460 bytes each
   (14600 bytes), as Linux.  4 gives RFC 3390's. */
#define TCP_INIT_CWND_SEGS              10
/* min_rtt is the least RTT seen over this long (Linux: 5 minutes) */
#define TCP_MIN_RTT_WIN_MS              (300 * 1000)
#define DPIP_TCP_MAX_SACK_NUM           4

/* ---- debug output ---------------------------------------------------- */

/* Per-module compile-time switches for DPIP_DEBUGF().  Output is only
   produced when the "dpip" rte_log type is at DEBUG level.  Per-packet
   chatter (input/output/window/queue tracing) is off by default; state
   changes, errors, retransmissions and resets are on. */
#define ETHARP_DEBUG     DPIP_DBG_OFF
#define NETIF_DEBUG      DPIP_DBG_ON
#define PBUF_DEBUG       DPIP_DBG_OFF
#define ICMP_DEBUG       DPIP_DBG_OFF
#define IP_DEBUG         DPIP_DBG_OFF
#define TCP_DEBUG        DPIP_DBG_ON
#define TCP_INPUT_DEBUG  DPIP_DBG_OFF
#define TCP_FR_DEBUG     DPIP_DBG_ON
#define TCP_RTO_DEBUG    DPIP_DBG_ON
#define TCP_CWND_DEBUG   DPIP_DBG_OFF
#define TCP_WND_DEBUG    DPIP_DBG_OFF
#define TCP_OUTPUT_DEBUG DPIP_DBG_OFF
#define TCP_RST_DEBUG    DPIP_DBG_ON
#define TCP_QLEN_DEBUG   DPIP_DBG_OFF
#define UDP_DEBUG        DPIP_DBG_OFF
#define IP6_DEBUG        DPIP_DBG_OFF

#include "dpip/debug.h"

#endif /* DPIP_HDR_OPT_H */
