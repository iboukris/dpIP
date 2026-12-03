/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 */

#ifndef DPIP_HDR_DEBUG_H
#define DPIP_HDR_DEBUG_H

#include "dpip/arch.h"

#include <rte_log.h>
#include <rte_debug.h>

/* All stack output goes through the "dpip" rte_log type, so the level is
   controlled by EAL (--log-level=dpip:debug) or rte_log_set_level(). */
extern int dpip_logtype;

#define DPIP_LOG(level, ...) \
	rte_log(RTE_LOG_ ## level, dpip_logtype, "dpip: " __VA_ARGS__)

/* Per-module debug switches (opt.h) are compile-time: DPIP_DBG_ON or
   DPIP_DBG_OFF.  The level/trace bits lwIP ORed into call sites are kept
   as no-ops so the call sites read the same. */
#define DPIP_DBG_ON            0x80U
#define DPIP_DBG_OFF           0x00U
#define DPIP_DBG_TRACE         0x00U
#define DPIP_DBG_STATE         0x00U
#define DPIP_DBG_LEVEL_WARNING 0x00U
#define DPIP_DBG_LEVEL_SERIOUS 0x00U
#define DPIP_DBG_LEVEL_SEVERE  0x00U

#define _DPIP_ARGS(...)        __VA_ARGS__
#define _DPIP_STRIP_PARENS(X)  X
#define DPIP_PASS_ARGS(X)      _DPIP_STRIP_PARENS(_DPIP_ARGS X)

/* DPIP_DEBUGF(MODULE_DEBUG, ("fmt", args)) */
#define DPIP_DEBUGF(flags, message) do { \
	if (((flags) & DPIP_DBG_ON) && \
	    rte_log_can_log(dpip_logtype, RTE_LOG_DEBUG)) \
		rte_log(RTE_LOG_DEBUG, dpip_logtype, DPIP_PASS_ARGS(message)); \
} while (0)

/* Invariant violation: abort. */
#define DPIP_ASSERT(message, assertion) do { \
	if (!(assertion)) \
		rte_panic("dpip: %s at %s:%d - %s\n", \
			  #assertion, __FILE__, __LINE__, message); \
} while (0)

/* Recoverable error: log and run the handler (typically a return). */
#define DPIP_ERROR(message, expression, handler) do { \
	if (!(expression)) { \
		DPIP_LOG(ERR, "%s\n", message); \
		handler; \
	} \
} while (0)

#endif /* DPIP_HDR_DEBUG_H */
