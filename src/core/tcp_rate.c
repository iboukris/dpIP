/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 */

/*
 * Delivery-rate estimation (draft-cheng-iccrg-delivery-rate-estimation,
 * also section 4.1 of the BBR drafts).
 *
 * Each segment, when sent, records how much the connection had delivered
 * by then and when.  An ACK that delivers segments takes the newest one
 * sent: the bytes delivered since its send over the longer of the send
 * interval (from the first send of its flight) and the ACK interval is the
 * rate.  A sample shorter than the minimum RTT is ACK compression, not
 * rate, and is dropped.  When the application leaves the window unfilled,
 * samples until that data is delivered are marked app-limited: they show
 * what the application offered, a lower bound on the path.
 */

#include "dpip/opt.h"
#include "dpip/tcp_cc.h"
#include "dpip/priv/tcp_priv.h"

void tcp_rate_sent(struct tcp_pcb *pcb, struct tcp_seg *seg, uint64_t now)
{
	/* the first of a flight: intervals start here */
	if (pcb->unacked == NULL) {
		pcb->first_send_us = now;
		pcb->delivered_us = now;
	}
	seg->rs_delivered = pcb->delivered;
	seg->rs_delivered_us = pcb->delivered_us;
	seg->rs_first_send_us = pcb->first_send_us;
	seg->rs_app_limited = pcb->app_limited != 0;
}

void tcp_rate_delivered(struct tcp_pcb *pcb, struct tcp_rate_sample *rs,
			const struct tcp_seg *seg, uint64_t now)
{
	pcb->delivered += seg->len;
	pcb->delivered_us = now;
	/* never sent itself: what tcp_split_unsent_seg() split off */
	if (seg->rs_delivered_us == 0)
		return;
	/* the newest send: most delivered then, the later send on a tie */
	if (rs->prior_us == 0 || seg->rs_delivered > rs->prior_delivered ||
	    (seg->rs_delivered == rs->prior_delivered && seg->xmit_us > rs->xmit_us)) {
		rs->prior_delivered = seg->rs_delivered;
		rs->prior_us = seg->rs_delivered_us;
		rs->xmit_us = seg->xmit_us;
		rs->is_app_limited = seg->rs_app_limited;
		rs->send_elapsed_us = (u32_t)(seg->xmit_us - seg->rs_first_send_us);
		pcb->first_send_us = seg->xmit_us;
	}
}

void tcp_rate_gen(struct tcp_pcb *pcb, struct tcp_rate_sample *rs)
{
	u32_t ack_elapsed;

	if (pcb->app_limited != 0 && pcb->delivered > pcb->app_limited)
		pcb->app_limited = 0;
	rs->interval_us = 0;
	if (rs->prior_us == 0)
		return;		/* nothing delivered */
	rs->delivered = (u32_t)(pcb->delivered - rs->prior_delivered);
	ack_elapsed = (u32_t)(pcb->delivered_us - rs->prior_us);
	rs->interval_us = RTE_MAX(rs->send_elapsed_us, ack_elapsed);
	if (rs->interval_us == 0 || rs->interval_us < tcp_minwin_get(&pcb->min_rtt)) {
		rs->interval_us = 0;
		return;
	}
	if (!rs->is_app_limited ||
	    (uint64_t)rs->delivered * US_PER_S / rs->interval_us > pcb->delivery_rate)
		pcb->delivery_rate = (uint64_t)rs->delivered * US_PER_S / rs->interval_us;
}

/* Called with nothing left to send: if the window is not full either, the
   application is the bottleneck until what is in flight is delivered. */
void tcp_rate_check_app_limited(struct tcp_pcb *pcb, u32_t pipe)
{
	if (pcb->unsent == NULL && pipe + pcb->mss <= pcb->cwnd)
		pcb->app_limited = RTE_MAX(pcb->delivered + pipe, (uint64_t)1);
}
