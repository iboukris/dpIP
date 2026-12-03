/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * Copyright (c) 2025 Isaac Boukris
 */

#ifndef DPIP_HDR_PBUF_H
#define DPIP_HDR_PBUF_H

#include "dpip/opt.h"
#include "dpip/err.h"

#include <rte_mbuf.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Packets are plain rte_mbufs; headers are prepended into the mbuf's
   default headroom (RTE_PKTMBUF_HEADROOM). */

/* Allocate an mbuf from dpip_pktmbuf_pool with 'length' bytes of data.
   NULL on exhaustion or when 'length' exceeds the data room. */
struct rte_mbuf *pbuf_alloc(u16_t length);

/* Shrink a chain to new_len bytes, freeing trailing segments. */
void pbuf_realloc(struct rte_mbuf *p, u32_t new_len);

u32_t pbuf_copy_partial(const struct rte_mbuf *p, void *dataptr, u32_t len,
			u32_t offset);

/* Whether p's pool is short of mbufs, under an eighth free: nothing is
   held back then (out-of-order data, fragments), so that reception goes
   on.  rte_mempool_avail_count() adds up every lcore's cache, so the
   answer is a sample, taken at most once a millisecond on an lcore. */
int pbuf_pool_short(const struct rte_mbuf *p);
/* The next call samples anew (for tests that drain the pool). */
void pbuf_pool_short_reset(void);

/* Deep copy of the whole chain (headroom not preserved). */
struct rte_mbuf *pbuf_clone(const struct rte_mbuf *p);

/* A new mbuf with hlen bytes for headers and p chained behind it, holding
   its own reference to p: for a caller's packet without the headroom.
   NULL when out of mbufs.  Once the result is sent, pbuf_header_unchain()
   frees it and gives p its own pkt_len back (chaining rewrote it). */
struct rte_mbuf *pbuf_header_chain(struct rte_mbuf *p, u16_t hlen);
void pbuf_header_unchain(struct rte_mbuf *q, struct rte_mbuf *p);

#ifdef __cplusplus
}
#endif
#endif /* DPIP_HDR_PBUF_H */
