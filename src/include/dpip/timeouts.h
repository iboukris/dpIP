/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * Copyright (c) 2025 Isaac Boukris
 */

#ifndef DPIP_HDR_TIMEOUTS_H
#define DPIP_HDR_TIMEOUTS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Arm the stack's periodic timers (TCP, ARP, ND6, reassembly) on the
   calling lcore; called by dpip_init().  sys_timeouts_fini() cancels every
   pending timer, the application's too. */
int sys_timeouts_init(void);
void sys_timeouts_fini(void);

/* Run expired timers.  Must be called from the poll loop. */
void sys_check_timeouts(void);

/* A one-shot timer of the calling lcore's instance, with the TSC's
   resolution: it fires from sys_check_timeouts(), so as precisely as the
   poll loop turns.  Arming one that is pending moves it.  Stopping one
   takes effect at once, from another timer's callback too, so a callback
   may free the owner of a timer due in the same pass (rte_timer marks
   every expired timer running before it calls the first, and a stop from
   a callback then fails). */
struct dpip_timer {
	uint64_t expire;	/* TSC cycles, while pending */
	void (*fn)(void *arg);
	void *arg;
	uint32_t pos;		/* 1 + index in the instance's heap; 0: not pending */
};

void dpip_timer_init(struct dpip_timer *t, void (*fn)(void *arg), void *arg);
int dpip_timer_arm_us(struct dpip_timer *t, uint64_t us);	/* 0, or -ENOMEM */
void dpip_timer_stop(struct dpip_timer *t);
int dpip_timer_pending(const struct dpip_timer *t);

#ifdef __cplusplus
}
#endif
#endif /* DPIP_HDR_TIMEOUTS_H */
