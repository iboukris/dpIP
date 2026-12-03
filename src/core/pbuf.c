/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * Copyright (c) 2025 Isaac Boukris
 */

#include "dpip/opt.h"
#include "dpip/debug.h"
#include "dpip/pbuf.h"
#include "dpip/init.h"
#include "dpip/sys.h"
#include "dpip/prot/ethernet.h"
#include "dpip/prot/ip6.h"
#include "dpip/prot/tcp.h"

#include <string.h>

struct rte_mbuf *pbuf_alloc(u16_t length)
{
	struct rte_mbuf *p = rte_pktmbuf_alloc(dpip_pktmbuf_pool);

	/* every header the stack prepends fits; options travel in 'length' */
	RTE_BUILD_BUG_ON(RTE_PKTMBUF_HEADROOM <
			 SIZEOF_ETH_HDR + SIZEOF_VLAN_HDR + IP6_HLEN + TCP_HLEN);
	if (p == NULL || rte_pktmbuf_append(p, length) == NULL) {
		DPIP_DEBUGF(PBUF_DEBUG, ("pbuf_alloc: no mbuf for %" U16_F " bytes\n",
					 length));
		rte_pktmbuf_free(p);
		return NULL;
	}
	return p;
}

/* Drop the last segment of a chain; returns the bytes removed.  Each
   owner of a shared chain (rte_pktmbuf_refcnt_update() on the head) holds
   every segment once, and none of them reaches this one any more. */
static u16_t chop_tail(struct rte_mbuf *p)
{
	struct rte_mbuf *prev = p;
	uint16_t owners = rte_mbuf_refcnt_read(p);

	while (prev->next != NULL) {
		if (prev->next->next == NULL) {
			struct rte_mbuf *tail = prev->next;
			u16_t tail_len = rte_pktmbuf_data_len(tail);

			prev->next = NULL;
			if (owners > 1)
				rte_mbuf_refcnt_update(tail, (int16_t)(1 - owners));
			rte_pktmbuf_free_seg(tail);
			p->pkt_len -= tail_len;
			p->nb_segs -= 1;
			return tail_len;
		}
		prev = prev->next;
	}
	return 0;
}

void pbuf_realloc(struct rte_mbuf *p, u32_t new_len)
{
	u32_t shrink;

	DPIP_ASSERT("pbuf_realloc: p != NULL", p != NULL);
	if (new_len >= rte_pktmbuf_pkt_len(p))
		return;		/* cannot grow */

	shrink = rte_pktmbuf_pkt_len(p) - new_len;
	/* rte_pktmbuf_trim only trims within the last segment, and counts in
	   16 bits; a frame may carry more than that behind its datagram */
	while (shrink > UINT16_MAX || rte_pktmbuf_trim(p, (u16_t)shrink) < 0)
		shrink -= chop_tail(p);
	if (rte_pktmbuf_data_len(rte_pktmbuf_lastseg(p)) == 0)
		chop_tail(p);
}

static __thread const struct rte_mempool *short_pool;
static __thread uint64_t short_sampled_us;
static __thread int short_verdict;

int pbuf_pool_short(const struct rte_mbuf *p)
{
	uint64_t now = sys_now_us();

	if (p->pool != short_pool || now - short_sampled_us >= 1000) {
		short_pool = p->pool;
		short_sampled_us = now;
		short_verdict = rte_mempool_avail_count(p->pool) < p->pool->size / 8;
	}
	return short_verdict;
}

void pbuf_pool_short_reset(void)
{
	short_pool = NULL;
}

u32_t
pbuf_copy_partial(const struct rte_mbuf *buf, void *dataptr, u32_t len,
		  u32_t offset)
{
	const struct rte_mbuf *p;
	u32_t copied = 0;

	DPIP_ERROR("pbuf_copy_partial: invalid buf", (buf != NULL), return 0);
	DPIP_ERROR("pbuf_copy_partial: invalid dataptr", (dataptr != NULL), return 0);

	for (p = buf; len != 0 && p != NULL; p = p->next) {
		u16_t n;

		if (offset != 0 && offset >= rte_pktmbuf_data_len(p)) {
			offset -= rte_pktmbuf_data_len(p);
			continue;
		}
		n = (u16_t)(rte_pktmbuf_data_len(p) - offset);
		if (n > len)
			n = len;
		memcpy((char *)dataptr + copied,
		       rte_pktmbuf_mtod(p, char *) + offset, n);
		copied += n;
		len -= n;
		offset = 0;
	}
	return copied;
}

struct rte_mbuf *pbuf_clone(const struct rte_mbuf *p)
{
	return rte_pktmbuf_copy(p, dpip_pktmbuf_pool, 0, rte_pktmbuf_pkt_len(p));
}

struct rte_mbuf *pbuf_header_chain(struct rte_mbuf *p, u16_t hlen)
{
	struct rte_mbuf *q = pbuf_alloc(hlen);

	if (q == NULL || rte_pktmbuf_pkt_len(p) == 0)
		return q;
	/* rte_pktmbuf_chain() takes no reference, unlike pbuf_chain() */
	rte_pktmbuf_refcnt_update(p, 1);
	if (rte_pktmbuf_chain(q, p) != 0) {
		rte_pktmbuf_refcnt_update(p, -1);
		rte_pktmbuf_free(q);
		return NULL;
	}
	return q;
}

void pbuf_header_unchain(struct rte_mbuf *q, struct rte_mbuf *p)
{
	/* only the head's pkt_len is read by a driver still holding q */
	if (q->next == p)
		p->pkt_len = q->pkt_len - q->data_len;
	rte_pktmbuf_free(q);
}
