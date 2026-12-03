/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * Copyright (c) 2025 Isaac Boukris
 */

#include "dpip/opt.h"
#include "dpip/stats.h"
#include "dpip/debug.h"

#include <string.h>

__thread struct stats_ dpip_stats;

void stats_init(void)
{
	memset(&dpip_stats, 0, sizeof(dpip_stats));
}

void stats_display_proto(const struct stats_proto *proto, const char *name)
{
	DPIP_LOG(INFO, "%s: xmit %" PRIu64 " recv %" PRIu64 " drop %" PRIu64
		 " chkerr %" PRIu64 " lenerr %" PRIu64 " memerr %" PRIu64
		 " rterr %" PRIu64 " proterr %" PRIu64 " opterr %" PRIu64
		 " err %" PRIu64 " cachehit %" PRIu64 "\n",
		 name, proto->xmit, proto->recv, proto->drop, proto->chkerr,
		 proto->lenerr, proto->memerr, proto->rterr, proto->proterr,
		 proto->opterr, proto->err, proto->cachehit);
}

void stats_display(void)
{
	stats_display_proto(&dpip_stats.link, "LINK");
	stats_display_proto(&dpip_stats.etharp, "ETHARP");
	stats_display_proto(&dpip_stats.ip, "IP");
	stats_display_proto(&dpip_stats.icmp, "ICMP");
	stats_display_proto(&dpip_stats.udp, "UDP");
	stats_display_proto(&dpip_stats.tcp, "TCP");
	stats_display_proto(&dpip_stats.ip6, "IPv6");
	stats_display_proto(&dpip_stats.icmp6, "ICMPv6");
	stats_display_proto(&dpip_stats.nd6, "ND6");
}
