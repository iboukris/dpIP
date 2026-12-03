/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 */

#include "dpip/opt.h"
#include "dpip/memp.h"
#include "dpip/init.h"

#include "dpip/udp.h"
#include "dpip/raw.h"
#include "dpip/tcp.h"
#include "dpip/etharp.h"
#include "dpip/priv/tcp_priv.h"
#include "dpip/priv/nd6_priv.h"

#include <stdlib.h>

static const size_t memp_sizes[MEMP_MAX] = {
	[MEMP_UDP_PCB]   = sizeof(struct udp_pcb),
	[MEMP_RAW_PCB]   = sizeof(struct raw_pcb),
	[MEMP_TCP_PCB]   = sizeof(struct tcp_pcb),
	[MEMP_TCP_SEG]   = sizeof(struct tcp_seg),
	[MEMP_ARP_QUEUE] = sizeof(struct etharp_q_entry),
	[MEMP_ND6_QUEUE] = sizeof(struct nd6_q_entry),
};

static void *malloc_alloc(void *ctx, memp_t type, size_t size)
{
	(void)ctx;
	(void)type;
	return malloc(size);
}

static void malloc_free(void *ctx, memp_t type, void *ptr)
{
	(void)ctx;
	(void)type;
	free(ptr);
}

static const struct dpip_allocator malloc_allocator = {
	.alloc = malloc_alloc,
	.free = malloc_free,
};

static __thread struct dpip_allocator allocator;
static __thread unsigned max_in_use, in_use;

void memp_init(const struct dpip_allocator *a, unsigned max)
{
	allocator = a != NULL ? *a : malloc_allocator;
	max_in_use = max;
}

void *memp_malloc(memp_t type)
{
	void *mem;

	if (max_in_use != 0 && in_use >= max_in_use)
		return NULL;
	mem = allocator.alloc(allocator.ctx, type, memp_sizes[type]);
	if (mem != NULL)
		in_use++;
	return mem;
}

void memp_free(memp_t type, void *mem)
{
	if (mem == NULL)
		return;
	DPIP_ASSERT("memp_free: more freed than allocated", in_use > 0);
	in_use--;
	allocator.free(allocator.ctx, type, mem);
}

unsigned dpip_control_blocks_in_use(void)
{
	return in_use;
}
