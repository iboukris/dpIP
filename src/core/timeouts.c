/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * Copyright (c) 2025 Isaac Boukris
 */

#include <errno.h>
#include <stdlib.h>

#include "dpip/opt.h"
#include "dpip/debug.h"
#include "dpip/sys.h"
#include "dpip/timeouts.h"
#include "dpip/priv/tcp_priv.h"
#include "dpip/etharp.h"
#include "dpip/nd6.h"
#include "dpip/ip_frag.h"

#include <rte_cycles.h>

/* The instance's pending timers: a binary heap on expiry.  Each timer
   keeps its position, so arming, moving and stopping are O(log n), and
   sys_check_timeouts() takes the due ones off one at a time, so a
   callback finds the heap as it left it.  Nothing is shared between
   lcores. */
static __thread struct {
	struct dpip_timer **t;
	uint32_t n, cap;
} heap;

static void heap_set(uint32_t i, struct dpip_timer *t)
{
	heap.t[i] = t;
	t->pos = i + 1;
}

static void heap_up(uint32_t i)
{
	struct dpip_timer *t = heap.t[i];

	while (i > 0 && heap.t[(i - 1) / 2]->expire > t->expire) {
		heap_set(i, heap.t[(i - 1) / 2]);
		i = (i - 1) / 2;
	}
	heap_set(i, t);
}

static void heap_down(uint32_t i)
{
	struct dpip_timer *t = heap.t[i];

	for (;;) {
		uint32_t m = 2 * i + 1;

		if (m >= heap.n)
			break;
		if (m + 1 < heap.n && heap.t[m + 1]->expire < heap.t[m]->expire)
			m++;
		if (heap.t[m]->expire >= t->expire)
			break;
		heap_set(i, heap.t[m]);
		i = m;
	}
	heap_set(i, t);
}

static void heap_remove(struct dpip_timer *t)
{
	uint32_t i = t->pos - 1;

	t->pos = 0;
	if (i != --heap.n) {
		heap_set(i, heap.t[heap.n]);
		heap_down(i);
		heap_up(i);
	}
}

void dpip_timer_init(struct dpip_timer *t, void (*fn)(void *arg), void *arg)
{
	t->fn = fn;
	t->arg = arg;
	t->pos = 0;
	t->expire = 0;
}

int dpip_timer_arm_us(struct dpip_timer *t, uint64_t us)
{
	uint64_t hz = rte_get_timer_hz();

	/* in two parts: the product overflows past about 100 minutes at 3 GHz */
	t->expire = rte_get_timer_cycles() + us / US_PER_S * hz +
		    us % US_PER_S * hz / US_PER_S;
	if (t->pos != 0) {
		heap_down(t->pos - 1);
		heap_up(t->pos - 1);
		return 0;
	}
	if (heap.n == heap.cap) {
		uint32_t cap = heap.cap != 0 ? 2 * heap.cap : 64;
		struct dpip_timer **a = realloc(heap.t, cap * sizeof(*a));

		if (a == NULL) {
			DPIP_LOG(ERR, "dpip_timer_arm_us: no memory for %u timers\n", cap);
			return -ENOMEM;
		}
		heap.t = a;
		heap.cap = cap;
	}
	heap_set(heap.n++, t);
	heap_up(heap.n - 1);
	return 0;
}

void dpip_timer_stop(struct dpip_timer *t)
{
	if (t->pos != 0)
		heap_remove(t);
}

int dpip_timer_pending(const struct dpip_timer *t)
{
	return t->pos != 0;
}

/* The due timers, each taken off before its callback runs: one that
   re-arms itself goes back behind now, so a pass ends. */
void sys_check_timeouts(void)
{
	uint64_t now = rte_get_timer_cycles();

	while (heap.n > 0 && heap.t[0]->expire <= now) {
		struct dpip_timer *t = heap.t[0];

		heap_remove(t);
		t->fn(t->arg);
	}
}

/* Stack-internal periodic timers.  tcp_tmr() is a no-op while no TCP
   PCB exists, so it is simply always armed.  Each is re-armed from the
   time it ran, not from when it was due: after the poll loop stalls, that
   would replay every missed tick back to back, and tcp_slowtmr's run
   through the RTO in microseconds. */
static __thread struct cyclic_timer {
	uint32_t interval_ms;
	void (*handler)(void);
	struct dpip_timer timer;
} cyclic_timers[] = {
	{ TCP_TMR_INTERVAL, tcp_tmr, { .fn = NULL } },
	{ ARP_TMR_INTERVAL, etharp_tmr, { .fn = NULL } },
	{ ND6_TMR_INTERVAL, nd6_tmr, { .fn = NULL } },
	{ 1000, ip_frag_tmr, { .fn = NULL } },
};

static void cyclic_timer_fired(void *arg)
{
	struct cyclic_timer *c = arg;

	c->handler();
	/* cannot fail: the slot it just left is free */
	dpip_timer_arm_us(&c->timer, (uint64_t)c->interval_ms * 1000);
}

int sys_timeouts_init(void)
{
	size_t i;

	for (i = 0; i < RTE_DIM(cyclic_timers); i++) {
		struct cyclic_timer *c = &cyclic_timers[i];
		int err;

		dpip_timer_init(&c->timer, cyclic_timer_fired, c);
		err = dpip_timer_arm_us(&c->timer, (uint64_t)c->interval_ms * 1000);
		if (err != 0) {
			sys_timeouts_fini();
			return err;
		}
	}
	return 0;
}

void sys_timeouts_fini(void)
{
	/* the pcbs took theirs with them; the application's are cancelled too */
	while (heap.n > 0)
		heap.t[--heap.n]->pos = 0;
	free(heap.t);
	heap.t = NULL;
	heap.cap = 0;
}
