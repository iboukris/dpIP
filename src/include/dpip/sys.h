/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * Author: Adam Dunkels <adam@sics.se>
 */

#ifndef DPIP_HDR_SYS_H
#define DPIP_HDR_SYS_H

#include "dpip/opt.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Calibrate sys_now(); called by dpip_init(). */
void sys_init(void);

/* Milliseconds on the lcore's timer clock.  Wraps at 32 bits: compare
   values only by difference. */
u32_t sys_now(void);

/* Microseconds on the same clock, 64 bits (never wraps in practice): for
   RTT samples and per-segment transmit times. */
uint64_t sys_now_us(void);

/* Cryptographically random, from a per-lcore getrandom(2) buffer. */
u32_t dpip_rand(void);

#ifdef __cplusplus
}
#endif
#endif /* DPIP_HDR_SYS_H */
