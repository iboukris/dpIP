/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * Copyright (c) 2025 Isaac Boukris
 */

#ifndef DPIP_HDR_INIT_H
#define DPIP_HDR_INIT_H

#include "dpip/opt.h"
#include "dpip/memp.h"

#include <rte_mempool.h>

#ifdef __cplusplus
extern "C" {
#endif

struct dpip_config {
	/* Pool for every packet the stack builds (required).  Received
	   mbufs may come from any pool. */
	struct rte_mempool *pktmbuf_pool;
	/* Most control blocks (pcbs, packets queued for address
	   resolution) allocated at once; 0 for no limit.  Past it the
	   stack drops what it cannot allocate: a queued packet, a
	   udp_new().  Bounds the memory a flood can take. */
	unsigned max_control_blocks;
	/* Where control blocks come from; NULL for malloc()/free(). */
	const struct dpip_allocator *allocator;
};

/* Create a stack instance on the calling lcore, after rte_eal_init().
   Every lcore that calls it gets its own, independent instance, one at a
   time: -EBUSY until dpip_fini().  Returns 0 or a negative errno. */
int dpip_init(const struct dpip_config *config);

/* Tear the calling lcore's instance down: every bound pcb freed, every
   netif removed, packets awaiting address resolution dropped, every
   pending dpip_timer (the application's too) cancelled.  A UDP pcb the
   application created and never bound (udp_connect() and udp_send*()
   bind it) is still its own to free, also after the lcore calls
   dpip_init() again if that keeps the allocator.  Not from a callback
   the stack runs. */
void dpip_fini(void);

/* Control blocks currently allocated (0 after dpip_fini() unless the
   application still holds unbound UDP pcbs). */
unsigned dpip_control_blocks_in_use(void);

/* The pool from struct dpip_config, for the stack's own allocations. */
extern __thread struct rte_mempool *dpip_pktmbuf_pool;

#ifdef __cplusplus
}
#endif
#endif /* DPIP_HDR_INIT_H */
