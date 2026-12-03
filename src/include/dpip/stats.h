/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * Copyright (c) 2025 Isaac Boukris
 */

#ifndef DPIP_HDR_STATS_H
#define DPIP_HDR_STATS_H

#include "dpip/arch.h"

#ifdef __cplusplus
extern "C" {
#endif

struct stats_proto {
	uint64_t xmit;		/* Transmitted packets. */
	uint64_t recv;		/* Received packets. */
	uint64_t drop;		/* Dropped packets. */
	uint64_t chkerr;	/* Checksum error. */
	uint64_t lenerr;	/* Invalid length error. */
	uint64_t memerr;	/* Out of memory error. */
	uint64_t rterr;		/* Routing error. */
	uint64_t proterr;	/* Protocol error. */
	uint64_t opterr;	/* Error in options. */
	uint64_t err;		/* Misc error. */
	uint64_t cachehit;
};

struct stats_ {
	struct stats_proto link;
	struct stats_proto etharp;
	struct stats_proto ip;
	struct stats_proto icmp;
	struct stats_proto udp;
	struct stats_proto tcp;
	struct stats_proto ip6;
	struct stats_proto icmp6;
	struct stats_proto nd6;
};

extern __thread struct stats_ dpip_stats;

void stats_init(void);
void stats_display(void);
void stats_display_proto(const struct stats_proto *proto, const char *name);

#define STATS_INC(x) ++dpip_stats.x

#define LINK_STATS_INC(x)   STATS_INC(x)
#define ETHARP_STATS_INC(x) STATS_INC(x)
#define IP_STATS_INC(x)     STATS_INC(x)
#define ICMP_STATS_INC(x)   STATS_INC(x)
#define UDP_STATS_INC(x)    STATS_INC(x)
#define TCP_STATS_INC(x)    STATS_INC(x)
#define IP6_STATS_INC(x)    STATS_INC(x)
#define ICMP6_STATS_INC(x)  STATS_INC(x)
#define ND6_STATS_INC(x)    STATS_INC(x)

#ifdef __cplusplus
}
#endif
#endif /* DPIP_HDR_STATS_H */
