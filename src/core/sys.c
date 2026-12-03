/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2001-2003 Swedish Institute of Computer Science.
 * Author: Adam Dunkels <adam@sics.se>
 */

#include "dpip/debug.h"
#include "dpip/sys.h"

#include <errno.h>
#include <sys/random.h>
#include <rte_cycles.h>
#include <rte_debug.h>
#include <rte_reciprocal.h>

static __thread struct rte_reciprocal_u64 cycles_per_ms, cycles_per_us;

void sys_init(void)
{
	cycles_per_ms = rte_reciprocal_value_u64(rte_get_timer_hz() / MS_PER_S);
	cycles_per_us = rte_reciprocal_value_u64(rte_get_timer_hz() / US_PER_S);
}

uint64_t sys_now_us(void)
{
	return rte_reciprocal_divide_u64(rte_get_timer_cycles(), &cycles_per_us);
}

/* Dividing by cycles per millisecond rather than multiplying the cycle
   count by 1000 first: that product overflows 64 bits after about 71 days
   of uptime at 3 GHz, and the clock (TCP's TSval) would jump backwards. */
u32_t sys_now(void)
{
	return (u32_t)rte_reciprocal_divide_u64(rte_get_timer_cycles(),
						&cycles_per_ms);
}

/* Not arc4random(): before glibc 2.41's vDSO it is a syscall per call. */
u32_t dpip_rand(void)
{
	static __thread u32_t pool[64];	/* 256 bytes: never a short read */
	static __thread unsigned int n;

	if (n == 0) {
		ssize_t r;

		while ((r = getrandom(pool, sizeof(pool), 0)) < 0 && errno == EINTR)
			;
		if (r != (ssize_t)sizeof(pool))
			rte_panic("getrandom: %zd\n", r);
		n = RTE_DIM(pool);
	}
	return pool[--n];
}
