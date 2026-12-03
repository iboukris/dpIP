/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 */

/*
 * CUBIC (RFC 9438).  After a loss the window follows
 *
 *	W_cubic(t) = C (t - K)^3 + W_max,	K = cbrt((W_max - cwnd_epoch) / C)
 *
 * from the start of the congestion avoidance stage: quickly back towards
 * the window where the loss happened, flat around it, faster again past
 * it.  Below the window Reno would have (W_est) it follows Reno instead.
 * Windows here are in segments, as in the RFC; time in seconds.
 */

#include <math.h>
#include <string.h>

#include "dpip/opt.h"
#include "dpip/sys.h"
#include "dpip/tcp_cc.h"
#include "dpip/priv/tcp_priv.h"

#define CUBIC_C    0.4
#define CUBIC_BETA 0.7

struct cubic {
	double w_max;		/* where the last loss happened */
	double cwnd_prior;	/* the window before the last reduction */
	double k;		/* seconds from the epoch to w_max */
	double w_est;		/* Reno's window over the same stage */
	double carry;		/* growth below a byte, carried over */
	double undo_w_max, undo_cwnd_prior;	/* before the last loss */
	uint64_t epoch_us;	/* start of the stage; 0: none yet */
	u8_t after_rto;
};

_Static_assert(sizeof(struct cubic) <= TCP_CC_PRIV_SIZE, "cubic state");

static double cubic_w(const struct cubic *c, double t)
{
	double d = t - c->k;

	return CUBIC_C * d * d * d + c->w_max;
}

static void cubic_cong_avoid(struct tcp_pcb *pcb, const struct tcp_cc_ack *ack)
{
	struct cubic *c = tcp_cc_priv(pcb);
	double mss = pcb->mss, cwnd = pcb->cwnd / mss, acked = ack->acked / mss;
	double t, target, next, grow;

	/* growth only while the window is used (RFC 9438 5.8) */
	if (!ack->cwnd_limited)
		return;
	if (pcb->cwnd < pcb->ssthresh) {
		tcp_cc_slow_start(pcb, ack);
		return;
	}
	if (c->epoch_us == 0) {
		c->epoch_us = ack->now_us;
		/* after an RTO, or above where the loss was: no plateau */
		if (c->after_rto || c->w_max <= cwnd) {
			c->w_max = cwnd;
			c->k = 0;
			c->after_rto = 0;
		} else {
			c->k = cbrt((c->w_max - cwnd) / CUBIC_C);
		}
		c->w_est = cwnd;
		if (c->cwnd_prior == 0)
			c->cwnd_prior = cwnd;
	}
	t = (double)(ack->now_us - c->epoch_us) / 1e6;

	/* Reno-friendly region (4.3): alpha makes the estimate as fast as
	   Reno with CUBIC's beta, until it passes the prior window */
	c->w_est += (c->w_est < c->cwnd_prior ?
		     3.0 * (1 - CUBIC_BETA) / (1 + CUBIC_BETA) : 1.0) * acked / cwnd;
	if (cubic_w(c, t) < c->w_est) {
		next = c->w_est;
	} else {
		/* where the curve is one RTT ahead, at most 1.5 times (4.4) */
		target = cubic_w(c, t + pcb->srtt_us / 1e6);
		target = RTE_MIN(RTE_MAX(target, cwnd), 1.5 * cwnd);
		next = cwnd + (target - cwnd) / cwnd * acked;
	}
	grow = (next - cwnd) * mss + c->carry;
	if (grow >= 1) {
		TCP_WND_INC(pcb->cwnd, (tcpwnd_size_t)RTE_MIN(grow, (double)UINT32_MAX));
		grow -= floor(grow);
	}
	c->carry = RTE_MAX(grow, 0.0);
}

/* 4.6 and fast convergence (4.7): a flow that lost below its previous
   w_max yields some of it to newcomers */
static u32_t cubic_ssthresh(struct tcp_pcb *pcb)
{
	struct cubic *c = tcp_cc_priv(pcb);
	double cwnd = (double)pcb->cwnd / pcb->mss;

	c->undo_w_max = c->w_max;
	c->undo_cwnd_prior = c->cwnd_prior;
	c->w_max = cwnd < c->w_max ? cwnd * (1 + CUBIC_BETA) / 2 : cwnd;
	c->cwnd_prior = cwnd;
	c->epoch_us = 0;
	c->carry = 0;
	return (u32_t)(pcb->cwnd * CUBIC_BETA);
}

/* 4.8: after an RTO, the first stage starts with K = 0 from wherever
   slow start leaves the window.  Sending again after the flight drained:
   the curve's time does not run while the connection idles (5.8), so the
   epoch moves by the idle time, from the last delivery. */
static void cubic_event(struct tcp_pcb *pcb, enum tcp_cc_event ev)
{
	struct cubic *c = tcp_cc_priv(pcb);
	uint64_t now;

	if (ev == TCP_CC_EVENT_RTO) {
		c->after_rto = 1;
		c->epoch_us = 0;
	} else if (ev == TCP_CC_EVENT_UNDO) {
		/* 4.9: the curve from before the loss that was not one */
		c->w_max = c->undo_w_max;
		c->cwnd_prior = c->undo_cwnd_prior;
		c->epoch_us = 0;
		c->after_rto = 0;
	} else if (ev == TCP_CC_EVENT_TX_START && c->epoch_us != 0) {
		now = sys_now_us();
		if (now > pcb->delivered_us && pcb->delivered_us > c->epoch_us)
			c->epoch_us += now - pcb->delivered_us;
	}
}

const struct tcp_cc_ops tcp_cc_cubic = {
	.name = "cubic",
	.cong_avoid = cubic_cong_avoid,
	.ssthresh = cubic_ssthresh,
	.event = cubic_event,
};
