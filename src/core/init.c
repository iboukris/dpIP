/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * Copyright (c) 2025 Isaac Boukris
 */

#include "dpip/opt.h"
#include "dpip/init.h"
#include "dpip/debug.h"
#include "dpip/stats.h"
#include "dpip/sys.h"
#include "dpip/memp.h"
#include "dpip/netif.h"
#include "dpip/ip.h"
#include "dpip/priv/tcp_priv.h"
#include "dpip/timeouts.h"
#include "dpip/etharp.h"
#include "dpip/nd6.h"
#include "dpip/udp.h"
#include "dpip/raw.h"
#include "dpip/ip_frag.h"

RTE_LOG_REGISTER(dpip_logtype, dpip, NOTICE);

__thread struct rte_mempool *dpip_pktmbuf_pool;

int dpip_init(const struct dpip_config *config)
{
	int err;

	if (config == NULL || config->pktmbuf_pool == NULL) {
		DPIP_LOG(ERR, "dpip_init: no pktmbuf_pool\n");
		return -EINVAL;
	}
	if (config->allocator != NULL &&
	    (config->allocator->alloc == NULL || config->allocator->free == NULL)) {
		DPIP_LOG(ERR, "dpip_init: allocator without alloc or free\n");
		return -EINVAL;
	}
	if (dpip_pktmbuf_pool != NULL)
		return -EBUSY;

	dpip_pktmbuf_pool = config->pktmbuf_pool;
	stats_init();
	memp_init(config->allocator, config->max_control_blocks);
	sys_init();
	ip_init();
	nd6_init();
	tcp_init();
	udp_init();
	raw_init();
	err = ip_frag_init();
	if (err != 0)
		goto fail;
	err = sys_timeouts_init();
	if (err != 0)
		goto fail;
	return 0;
fail:
	tcp_fini();
	ip_frag_fini();
	dpip_pktmbuf_pool = NULL;
	return err;
}

void dpip_fini(void)
{
	/* connections first, while the interfaces can still carry their RSTs */
	tcp_fini();
	udp_fini();
	raw_fini();
	while (netif_list != NULL)
		netif_remove(netif_list);
	ip_frag_fini();
	sys_timeouts_fini();
	dpip_pktmbuf_pool = NULL;
}
