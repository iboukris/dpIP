/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 */

/*
 * BBR v1 (draft-cardwell-iccrg-bbr-congestion-control-00).
 *
 * BBR models the path instead of reacting to loss: the bottleneck
 * bandwidth (the most delivered per second over the last ten rounds) and
 * the round-trip propagation delay (the least RTT over ten seconds).  It
 * paces at a gain times the bandwidth and keeps about two bandwidth-delay
 * products in flight:
 *
 *   STARTUP    pacing and cwnd gain 2/ln 2, until three rounds without
 *              25% more bandwidth: the pipe is full
 *   DRAIN      pacing gain ln 2 / 2, until what is in flight is one BDP
 *   PROBE_BW   pacing gains 5/4, 3/4, then 1 for six rounds, over and
 *              over: probe for more, drain the queue that made
 *   PROBE_RTT  every ten seconds without a new least RTT, four segments
 *              in flight for 200 ms and a round, to measure it again
 *
 * Losses only bound the window for the round recovery starts in (packet
 * conservation); the window before recovery or an RTO comes back after it.
 *
 * Gains are in 1/256ths.  The stack paces at pcb->pacing_rate.
 */

#include <rte_random.h>

#include "dpip/opt.h"
#include "dpip/sys.h"
#include "dpip/tcp_cc.h"
#include "dpip/priv/tcp_priv.h"

#define BBR_UNIT	256
#define BBR_HIGH_GAIN	739	/* 2/ln 2 */
#define BBR_DRAIN_GAIN	89	/* ln 2 / 2 */
#define BBR_CWND_GAIN	512	/* PROBE_BW */
#define BBR_BW_ROUNDS	10
#define BBR_MIN_RTT_WIN_US	(10 * US_PER_S)
#define BBR_PROBE_RTT_US	(200 * 1000)
#define BBR_MIN_CWND_SEGS	4
#define BBR_CYCLE_LEN	8

static const u16_t bbr_cycle_gain[BBR_CYCLE_LEN] = {
	BBR_UNIT * 5 / 4, BBR_UNIT * 3 / 4,
	BBR_UNIT, BBR_UNIT, BBR_UNIT, BBR_UNIT, BBR_UNIT, BBR_UNIT,
};

enum bbr_mode { BBR_STARTUP, BBR_DRAIN, BBR_PROBE_BW, BBR_PROBE_RTT };

struct bbr {
	uint64_t bw[BBR_BW_ROUNDS];	/* bytes/s, the most in each round */
	uint64_t full_bw;		/* bandwidth when growth last passed 25% */
	uint64_t next_round_delivered;	/* a round ends when this is delivered */
	uint64_t min_rtt_stamp_us;
	uint64_t cycle_stamp_us;
	uint64_t probe_rtt_done_us;
	u32_t round_count;
	u32_t bw_round;			/* of the last sample bw[] took */
	u32_t min_rtt_us;		/* UINT32_MAX: none yet */
	u32_t prior_cwnd;		/* before recovery or PROBE_RTT */
	u16_t pacing_gain, cwnd_gain;
	u8_t mode, cycle_idx, full_bw_cnt;
	u8_t filled_pipe, round_start, packet_conservation;
	u8_t recovery_start, probe_rtt_round_done, idle_restart;
};

_Static_assert(sizeof(struct bbr) <= TCP_CC_PRIV_SIZE, "bbr state");

static uint64_t bbr_max_bw(const struct bbr *b)
{
	uint64_t m = 0;
	unsigned i;

	for (i = 0; i < BBR_BW_ROUNDS; i++)
		m = RTE_MAX(m, b->bw[i]);
	return m;
}

/* gain times the bandwidth-delay product, in bytes; before there is a
   model, the initial window */
static u32_t bbr_bdp(const struct tcp_pcb *pcb, const struct bbr *b, u32_t gain)
{
	uint64_t bw = bbr_max_bw(b);

	if (bw == 0 || b->min_rtt_us == UINT32_MAX)
		return (u32_t)RTE_MIN((uint64_t)TCP_INIT_CWND_SEGS * pcb->mss * gain / BBR_UNIT,
				      (uint64_t)UINT32_MAX);
	return (u32_t)RTE_MIN(bw * b->min_rtt_us / US_PER_S * gain / BBR_UNIT,
			      (uint64_t)UINT32_MAX);
}

static void bbr_set_pacing_rate(struct tcp_pcb *pcb, struct bbr *b, u32_t gain)
{
	uint64_t bw = bbr_max_bw(b), rate;

	if (bw == 0) {
		/* no sample yet: the window over the RTT, at the high gain */
		u32_t rtt = pcb->srtt_us != 0 ? pcb->srtt_us : 1000;

		rate = (uint64_t)pcb->cwnd * US_PER_S / rtt * BBR_HIGH_GAIN / BBR_UNIT;
	} else {
		rate = bw * gain / BBR_UNIT * 99 / 100;	/* a little below */
	}
	if (b->filled_pipe || rate > pcb->pacing_rate)
		pcb->pacing_rate = rate;
}

static void bbr_save_cwnd(const struct tcp_pcb *pcb, struct bbr *b)
{
	if (b->mode != BBR_PROBE_RTT && !b->packet_conservation)
		b->prior_cwnd = pcb->cwnd;
	else
		b->prior_cwnd = RTE_MAX(b->prior_cwnd, pcb->cwnd);
}

static void bbr_enter_startup(struct bbr *b)
{
	b->mode = BBR_STARTUP;
	b->pacing_gain = b->cwnd_gain = BBR_HIGH_GAIN;
}

static void bbr_enter_probe_bw(struct bbr *b, uint64_t now)
{
	b->mode = BBR_PROBE_BW;
	b->cwnd_gain = BBR_CWND_GAIN;
	/* any phase but the draining one */
	b->cycle_idx = (u8_t)((2 + rte_rand_max(BBR_CYCLE_LEN - 1)) % BBR_CYCLE_LEN);
	b->pacing_gain = bbr_cycle_gain[b->cycle_idx];
	b->cycle_stamp_us = now;
}

static void bbr_update_round(struct tcp_pcb *pcb, struct bbr *b, const struct tcp_cc_ack *ack)
{
	b->round_start = 0;
	if (ack->rs.prior_us != 0 && ack->rs.prior_delivered >= b->next_round_delivered) {
		b->next_round_delivered = pcb->delivered;
		b->round_count++;
		b->round_start = 1;
		b->packet_conservation = 0;
	}
}

static void bbr_update_bw(struct bbr *b, const struct tcp_cc_ack *ack)
{
	uint64_t bw, *slot;
	u32_t r;

	if (ack->rs.interval_us == 0 || ack->rs.delivered == 0)
		return;
	bw = (uint64_t)ack->rs.delivered * US_PER_S / ack->rs.interval_us;
	/* an application-limited sample is a floor: only if it is news */
	if (ack->rs.is_app_limited && bw < bbr_max_bw(b))
		return;
	/* The rounds since the last sample taken leave the window now, not as
	   they pass (as Linux's filter, aged when it is fed): rounds of an
	   application with little to send would empty it, and the first of
	   their samples would then be the bandwidth. */
	for (r = RTE_MIN(b->round_count - b->bw_round, (u32_t)BBR_BW_ROUNDS); r > 0; r--)
		b->bw[(b->round_count - r + 1) % BBR_BW_ROUNDS] = 0;
	b->bw_round = b->round_count;
	slot = &b->bw[b->round_count % BBR_BW_ROUNDS];
	*slot = RTE_MAX(*slot, bw);
}

static void bbr_update_cycle(struct tcp_pcb *pcb, struct bbr *b, const struct tcp_cc_ack *ack)
{
	u32_t prior_inflight = ack->in_flight + ack->delivered;
	int full, next;

	if (b->mode != BBR_PROBE_BW)
		return;
	full = ack->now_us - b->cycle_stamp_us > b->min_rtt_us;
	if (b->pacing_gain > BBR_UNIT)		/* probing: until a queue forms */
		next = full && (ack->lost > 0 ||
				prior_inflight >= bbr_bdp(pcb, b, b->pacing_gain));
	else if (b->pacing_gain < BBR_UNIT)	/* draining: until it is gone */
		next = full || prior_inflight <= bbr_bdp(pcb, b, BBR_UNIT);
	else
		next = full;
	if (next) {
		b->cycle_idx = (b->cycle_idx + 1) % BBR_CYCLE_LEN;
		b->pacing_gain = bbr_cycle_gain[b->cycle_idx];
		b->cycle_stamp_us = ack->now_us;
	}
}

static void bbr_check_full_pipe(struct bbr *b, const struct tcp_cc_ack *ack)
{
	uint64_t bw = bbr_max_bw(b);

	if (b->filled_pipe || !b->round_start || ack->rs.is_app_limited)
		return;
	if (bw >= b->full_bw * 5 / 4) {
		b->full_bw = bw;
		b->full_bw_cnt = 0;
		return;
	}
	if (++b->full_bw_cnt >= 3)
		b->filled_pipe = 1;
}

static void bbr_check_drain(struct tcp_pcb *pcb, struct bbr *b, const struct tcp_cc_ack *ack)
{
	if (b->mode == BBR_STARTUP && b->filled_pipe) {
		b->mode = BBR_DRAIN;
		b->pacing_gain = BBR_DRAIN_GAIN;
		b->cwnd_gain = BBR_HIGH_GAIN;
	}
	if (b->mode == BBR_DRAIN && ack->in_flight <= bbr_bdp(pcb, b, BBR_UNIT))
		bbr_enter_probe_bw(b, ack->now_us);
}

static void bbr_update_min_rtt(struct tcp_pcb *pcb, struct bbr *b, const struct tcp_cc_ack *ack)
{
	int expired = ack->now_us > b->min_rtt_stamp_us + BBR_MIN_RTT_WIN_US;

	if (ack->rtt_us != 0 && (ack->rtt_us <= b->min_rtt_us || expired)) {
		b->min_rtt_us = ack->rtt_us;
		b->min_rtt_stamp_us = ack->now_us;
	}
	if (expired && !b->idle_restart && b->mode != BBR_PROBE_RTT) {
		b->mode = BBR_PROBE_RTT;
		b->pacing_gain = b->cwnd_gain = BBR_UNIT;
		bbr_save_cwnd(pcb, b);
		b->probe_rtt_done_us = 0;
	}
	if (b->mode == BBR_PROBE_RTT) {
		/* whatever this samples is not the path's capacity */
		pcb->app_limited = RTE_MAX(pcb->delivered + ack->in_flight, (uint64_t)1);
		if (b->probe_rtt_done_us == 0 &&
		    ack->in_flight <= BBR_MIN_CWND_SEGS * (u32_t)pcb->mss) {
			b->probe_rtt_done_us = ack->now_us + BBR_PROBE_RTT_US;
			b->probe_rtt_round_done = 0;
			b->next_round_delivered = pcb->delivered;
		} else if (b->probe_rtt_done_us != 0) {
			if (b->round_start)
				b->probe_rtt_round_done = 1;
			if (b->probe_rtt_round_done && ack->now_us > b->probe_rtt_done_us) {
				b->min_rtt_stamp_us = ack->now_us;
				pcb->cwnd = RTE_MAX(pcb->cwnd, b->prior_cwnd);
				if (b->filled_pipe)
					bbr_enter_probe_bw(b, ack->now_us);
				else
					bbr_enter_startup(b);
			}
		}
	}
	if (ack->delivered > 0)
		b->idle_restart = 0;
}

static void bbr_set_cwnd(struct tcp_pcb *pcb, struct bbr *b, const struct tcp_cc_ack *ack)
{
	u32_t mss = pcb->mss, cwnd = pcb->cwnd, target;

	if (ack->lost > 0)
		cwnd = cwnd > ack->lost + mss ? cwnd - ack->lost : mss;
	if (b->recovery_start) {
		/* packet conservation: what is out, and what this ACK let out */
		b->recovery_start = 0;
		cwnd = ack->in_flight + RTE_MAX(ack->delivered, mss);
	} else if (b->packet_conservation) {
		cwnd = RTE_MAX(cwnd, ack->in_flight + ack->delivered);
	} else {
		target = bbr_bdp(pcb, b, b->cwnd_gain) +
			 3 * tcp_pace_quantum(pcb, pcb->pacing_rate);
		if (b->filled_pipe)
			cwnd = RTE_MIN(cwnd + ack->delivered, target);
		else if (cwnd < target || pcb->delivered < (uint64_t)TCP_INIT_CWND_SEGS * mss)
			cwnd += ack->delivered;
	}
	cwnd = RTE_MAX(cwnd, BBR_MIN_CWND_SEGS * mss);
	if (b->mode == BBR_PROBE_RTT)
		cwnd = RTE_MIN(cwnd, BBR_MIN_CWND_SEGS * mss);
	pcb->cwnd = cwnd;
}

static void bbr_cong_control(struct tcp_pcb *pcb, const struct tcp_cc_ack *ack)
{
	struct bbr *b = tcp_cc_priv(pcb);

	bbr_update_round(pcb, b, ack);
	bbr_update_bw(b, ack);
	bbr_update_cycle(pcb, b, ack);
	bbr_check_full_pipe(b, ack);
	bbr_check_drain(pcb, b, ack);
	bbr_update_min_rtt(pcb, b, ack);
	bbr_set_pacing_rate(pcb, b, b->pacing_gain);
	bbr_set_cwnd(pcb, b, ack);
}

/* A loss (recovery begins, a probe repaired one, or an RTO): remember the
   window, conserve packets for a round; RECOVERY_END, at once after a
   probe, gives the window back.  ssthresh means nothing to BBR. */
static u32_t bbr_ssthresh(struct tcp_pcb *pcb)
{
	struct bbr *b = tcp_cc_priv(pcb);

	bbr_save_cwnd(pcb, b);
	b->packet_conservation = 1;
	b->recovery_start = 1;
	b->next_round_delivered = pcb->delivered;
	return pcb->ssthresh;
}

static void bbr_event(struct tcp_pcb *pcb, enum tcp_cc_event ev)
{
	struct bbr *b = tcp_cc_priv(pcb);

	switch (ev) {
	case TCP_CC_EVENT_RECOVERY_END:
	case TCP_CC_EVENT_UNDO:
		pcb->cwnd = RTE_MAX(pcb->cwnd, b->prior_cwnd);
		b->packet_conservation = 0;
		b->recovery_start = 0;
		break;
	case TCP_CC_EVENT_RTO:
		/* the window starts over from one segment, the model stays */
		b->recovery_start = 0;
		b->packet_conservation = 0;
		b->full_bw = 0;
		break;
	case TCP_CC_EVENT_TX_START:
		/* restart from idle: at the bandwidth, no probing gain */
		if (pcb->app_limited != 0) {
			b->idle_restart = 1;
			if (b->mode == BBR_PROBE_BW)
				bbr_set_pacing_rate(pcb, b, BBR_UNIT);
		}
		break;
	}
}

static void bbr_init(struct tcp_pcb *pcb)
{
	struct bbr *b = tcp_cc_priv(pcb);

	b->min_rtt_us = pcb->srtt_us != 0 ? tcp_minwin_get(&pcb->min_rtt) : UINT32_MAX;
	b->min_rtt_stamp_us = sys_now_us();
	b->next_round_delivered = pcb->delivered;
	bbr_enter_startup(b);
}

const struct tcp_cc_ops tcp_cc_bbr = {
	.name = "bbr",
	.init = bbr_init,
	.cong_control = bbr_cong_control,
	.ssthresh = bbr_ssthresh,
	.event = bbr_event,
};
