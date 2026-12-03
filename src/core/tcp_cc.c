/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 */

/*
 * Congestion control: the registry, the stack's side of the interface
 * (tcp_cc.h), proportional rate reduction, and Reno.
 */

#include <string.h>

#include "dpip/opt.h"
#include "dpip/sys.h"
#include "dpip/tcp_cc.h"
#include "dpip/priv/tcp_priv.h"

extern const struct tcp_cc_ops tcp_cc_reno, tcp_cc_cubic, tcp_cc_bbr;

static __thread const struct tcp_cc_ops *tcp_cc_algs[TCP_CC_MAX] = {
	&tcp_cc_cubic, &tcp_cc_reno, &tcp_cc_bbr,
};
static __thread const struct tcp_cc_ops *tcp_cc_dflt = &tcp_cc_cubic;

static const struct tcp_cc_ops *tcp_cc_find(const char *name)
{
	unsigned i;

	for (i = 0; i < TCP_CC_MAX && tcp_cc_algs[i] != NULL; i++)
		if (strcmp(tcp_cc_algs[i]->name, name) == 0)
			return tcp_cc_algs[i];
	return NULL;
}

err_t tcp_cc_register(const struct tcp_cc_ops *ops)
{
	unsigned i;

	if (ops == NULL || ops->name == NULL ||
	    (ops->cong_avoid == NULL && ops->cong_control == NULL) ||
	    ops->ssthresh == NULL || strlen(ops->name) >= TCP_CC_NAME_MAX ||
	    tcp_cc_find(ops->name) != NULL)
		return ERR_VAL;
	for (i = 0; i < TCP_CC_MAX; i++) {
		if (tcp_cc_algs[i] == NULL) {
			tcp_cc_algs[i] = ops;
			return ERR_OK;
		}
	}
	return ERR_MEM;
}

void tcp_cc_init(struct tcp_pcb *pcb, const struct tcp_cc_ops *ops)
{
	pcb->cc = ops != NULL ? ops : tcp_cc_dflt;
	memset(pcb->cc_priv, 0, sizeof(pcb->cc_priv));
	pcb->pacing_rate = 0;
	if (pcb->cc->init != NULL)
		pcb->cc->init(pcb);
}

err_t tcp_set_congestion_control(struct tcp_pcb *pcb, const char *name)
{
	const struct tcp_cc_ops *ops = name != NULL ? tcp_cc_find(name) : NULL;

	if (pcb == NULL || ops == NULL)
		return ERR_VAL;
	if (ops != pcb->cc)
		tcp_cc_init(pcb, ops);
	return ERR_OK;
}

const char *tcp_get_congestion_control(const struct tcp_pcb *pcb)
{
	return pcb->cc->name;
}

err_t tcp_set_default_congestion_control(const char *name)
{
	const struct tcp_cc_ops *ops = name != NULL ? tcp_cc_find(name) : NULL;

	if (ops == NULL)
		return ERR_VAL;
	tcp_cc_dflt = ops;
	return ERR_OK;
}

const char *tcp_get_default_congestion_control(void)
{
	return tcp_cc_dflt->name;
}

/* A new instance's default is the stack's; what was registered on the
   lcore stays. */
void tcp_cc_default_reset(void)
{
	tcp_cc_dflt = &tcp_cc_cubic;
}

/* HyStart++ (RFC 9406 4.3) */
#define HS_SS			0	/* standard slow start */
#define HS_CSS			1	/* conservative slow start */
#define HS_DONE			2	/* not the initial slow start any more */
#define HS_MIN_RTT_THRESH_US	4000
#define HS_MAX_RTT_THRESH_US	16000
#define HS_MIN_RTT_DIVISOR	8
#define HS_N_RTT_SAMPLE		8
#define HS_CSS_GROWTH_DIVISOR	4
#define HS_CSS_ROUNDS		5

/* Every ACK of the initial slow start, whether it grows the window or
   not: rounds and their least RTT.  Ends slow start after the CSS rounds
   (ssthresh = cwnd). */
static void tcp_hystart(struct tcp_pcb *pcb, const struct tcp_cc_ack *ack)
{
	typeof(pcb->hystart) *h = &pcb->hystart;

	if (h->state == HS_DONE || (pcb->flags & TF_RTO) || pcb->cwnd >= pcb->ssthresh)
		return;
	/* a round ends when what was sent at its start is acknowledged */
	if (!h->started || TCP_SEQ_GEQ(pcb->lastack, h->window_end)) {
		h->started = 1;
		h->last_min_rtt = h->cur_min_rtt;
		h->cur_min_rtt = UINT32_MAX;
		h->samples = 0;
		h->window_end = pcb->snd_nxt;
		if (h->state == HS_CSS && ++h->css_rounds >= HS_CSS_ROUNDS) {
			pcb->ssthresh = pcb->cwnd;
			h->state = HS_DONE;
			return;
		}
	}
	if (ack->rtt_us != 0) {
		h->cur_min_rtt = RTE_MIN(h->cur_min_rtt, ack->rtt_us);
		h->samples++;
	}
	if (h->samples >= HS_N_RTT_SAMPLE && h->cur_min_rtt != UINT32_MAX &&
	    h->last_min_rtt != UINT32_MAX && h->last_min_rtt != 0) {
		u32_t thresh = RTE_MIN(RTE_MAX(h->last_min_rtt / HS_MIN_RTT_DIVISOR,
					       (u32_t)HS_MIN_RTT_THRESH_US),
				       (u32_t)HS_MAX_RTT_THRESH_US);

		if (h->state == HS_SS && h->cur_min_rtt >= h->last_min_rtt + thresh) {
			h->css_baseline = h->cur_min_rtt;
			h->css_rounds = 0;
			h->state = HS_CSS;
		} else if (h->state == HS_CSS && h->cur_min_rtt < h->css_baseline) {
			h->state = HS_SS;	/* the rise was not a queue */
		}
	}
}

void tcp_cc_slow_start(struct tcp_pcb *pcb, const struct tcp_cc_ack *ack)
{
	u32_t l = (pcb->flags & TF_RTO) ? 1 : 2, inc;

	inc = RTE_MIN(ack->acked, l * pcb->mss);
	if (pcb->hystart.state == HS_CSS)
		inc /= HS_CSS_GROWTH_DIVISOR;
	TCP_WND_INC(pcb->cwnd, inc);
}

/* A loss: the algorithm's threshold, never below two segments.  Slow
   start is no longer the initial one. */
void tcp_cc_loss(struct tcp_pcb *pcb)
{
	pcb->ssthresh = RTE_MAX(pcb->cc->ssthresh(pcb), 2U * pcb->mss);
	pcb->bytes_acked = 0;
	pcb->hystart.state = HS_DONE;
}

/* Undo (RFC 3708, as Linux's undo_retrans): a loss episode remembers
   the window before it and counts its resends; each D-SACK for data it
   covered says one was needless.  When none is left the episode was
   reordering or a late ACK, not loss: the window comes back.  D-SACKs
   are awaited until a round after the episode. */
static void tcp_cc_undo_arm(struct tcp_pcb *pcb)
{
	if (!(pcb->flags & TF_SACK))
		return;		/* no D-SACK to tell */
	pcb->undo_cwnd = pcb->cwnd;
	pcb->undo_ssthresh = pcb->ssthresh;
	pcb->undo_marker = pcb->lastack;
	pcb->undo_retrans = 0;
	pcb->undo_on = 1;
	pcb->undo_end_on = 0;
}

/* The retransmission timer fired: one segment (RFC 5681 3.1); ssthresh
   falls only on the first timeout of an episode, a segment resent by the
   timer again leaves it alone.  Nor is a timeout in fast recovery a first
   one: the reduction was made, and another would be from PRR's window (or
   NewReno's inflated one), the undo state rewritten with it. */
void tcp_cc_rto(struct tcp_pcb *pcb, int first)
{
	if (pcb->state < ESTABLISHED)
		return;		/* a lost SYN says nothing of the path (as Linux) */
	if (first) {
		tcp_cc_undo_arm(pcb);
		tcp_cc_loss(pcb);
	}
	pcb->cwnd = pcb->mss;
	pcb->bytes_acked = 0;
	if (pcb->cc->event != NULL)
		pcb->cc->event(pcb, TCP_CC_EVENT_RTO);
}

/* SACK recovery begins; it ends when what is sent now is acknowledged.
   PRR spreads the reduction to ssthresh over the ACKs of the flight that
   was out (RecoverFS). */
void tcp_cc_enter_recovery(struct tcp_pcb *pcb)
{
	tcp_cc_undo_arm(pcb);
	tcp_cc_loss(pcb);
	pcb->prr_delivered = 0;
	pcb->prr_out = 0;
	pcb->prr_recover_fs = 0;	/* tcp_prr_ack()'s, at the first delivery */
	pcb->tlp_out = 0;	/* recovery is the congestion response (RFC 8985 7.4.1) */
	pcb->recover = pcb->snd_nxt;
	tcp_set_flags(pcb, TF_INFR);
	pcb->stats.recoveries++;
}

/* RFC 9937 3: what may be sent on this ACK.  Above ssthresh, in
   proportion to what was delivered; below it, back up towards ssthresh
   by at most what was delivered (plus a segment on an ACK that advanced
   the cumulative point and showed no new loss: PRR-SSRB, else PRR-CRB). */
static void tcp_prr_ack(struct tcp_pcb *pcb, u32_t delivered, int safe)
{
	u32_t pipe = tcp_pipe(pcb);
	int64_t sndcnt;

	if (delivered == 0)
		return;		/* the window stays: what was found lost fills the room it left */
	/* RecoverFS (RFC 9937 6.1): what the episode may see delivered --
	   the flight when it began, less what was SACKed before the ACK
	   that began it, which is not delivered again.  Before this ACK,
	   then, the first to deliver anything: that one, or the next after
	   the reordering timer. */
	if (pcb->prr_recover_fs == 0)
		pcb->prr_recover_fs = RTE_MAX(pcb->recover - pcb->lastack + delivered -
					      pcb->sacked_bytes, 1U);
	pcb->prr_delivered += delivered;
	if (pipe > pcb->ssthresh) {
		sndcnt = (int64_t)(((uint64_t)pcb->prr_delivered * pcb->ssthresh +
				    pcb->prr_recover_fs - 1) / pcb->prr_recover_fs) -
			 pcb->prr_out;
	} else {
		/* PRR-CRB; a segment more on a safe ACK (PRR-SSRB) */
		int64_t limit = RTE_MAX((int64_t)pcb->prr_delivered - pcb->prr_out,
					(int64_t)delivered);

		if (safe)
			limit += pcb->mss;
		sndcnt = RTE_MIN((int64_t)pcb->ssthresh - pipe, limit);
	}
	pcb->cwnd = pipe + (u32_t)RTE_MAX(sndcnt, (int64_t)0);
}

static void tcp_cc_undo(struct tcp_pcb *pcb)
{
	pcb->undo_on = 0;
	if (!tcp_cc_owns_cwnd(pcb)) {
		pcb->cwnd = RTE_MAX(pcb->cwnd, pcb->undo_cwnd);
		pcb->ssthresh = RTE_MAX(pcb->ssthresh, pcb->undo_ssthresh);
	}
	tcp_clear_flags(pcb, TF_INFR);
	pcb->stats.undos++;
	if (pcb->cc->event != NULL)
		pcb->cc->event(pcb, TCP_CC_EVENT_UNDO);
}

/* A D-SACK below the cumulative ACK, for data the episode resent (its
   segments are freed by then: the range they covered stands for them --
   a duplicate the network made elsewhere does not count). */
void tcp_cc_dsack(struct tcp_pcb *pcb, u32_t dsack_right, u32_t prior_lastack)
{
	if (!pcb->undo_on || pcb->undo_retrans == 0 ||
	    !TCP_SEQ_GT(dsack_right, pcb->undo_lo) ||
	    TCP_SEQ_GT(dsack_right, pcb->undo_hi) ||
	    TCP_SEQ_GT(dsack_right, prior_lastack))
		return;
	if (--pcb->undo_retrans == 0)
		tcp_cc_undo(pcb);
}

/* fast or RTO recovery is over: the D-SACKs have a round more to come */
void tcp_cc_episode_end(struct tcp_pcb *pcb)
{
	if (pcb->undo_on) {
		pcb->undo_end = pcb->snd_nxt;
		pcb->undo_end_on = 1;
	}
}

static void tcp_cc_undo_expire(struct tcp_pcb *pcb)
{
	if (pcb->undo_on && pcb->undo_end_on && TCP_SEQ_GT(pcb->lastack, pcb->undo_end))
		pcb->undo_on = 0;
}

void tcp_cc_recovery_end(struct tcp_pcb *pcb)
{
	tcp_cc_episode_end(pcb);
	if (!tcp_cc_owns_cwnd(pcb))
		pcb->cwnd = pcb->ssthresh;
	pcb->bytes_acked = 0;
	if (pcb->cc->event != NULL)
		pcb->cc->event(pcb, TCP_CC_EVENT_RECOVERY_END);
}

/* Pacing for a window-based algorithm, when asked for: the window per
   smoothed RTT, twice that in slow start to leave room for growth, 1.2
   times after (Linux's tcp_update_pacing_rate ratios). */
static void tcp_cc_update_pacing(struct tcp_pcb *pcb)
{
	uint64_t rate;

	if (!pcb->pacing || tcp_cc_owns_cwnd(pcb) || pcb->srtt_us == 0)
		return;
	rate = (uint64_t)pcb->cwnd * US_PER_S / pcb->srtt_us;
	pcb->pacing_rate = pcb->cwnd < pcb->ssthresh ? 2 * rate : rate * 6 / 5;
}

/* At the end of an ACK's processing, after loss detection.  Without SACK,
   NewReno's window inflation in tcp_receive() runs recovery. */
void tcp_cc_ack(struct tcp_pcb *pcb, struct tcp_cc_ack *ack, int safe)
{
	if (pcb->state < ESTABLISHED)
		return;
	tcp_cc_undo_expire(pcb);
	if (tcp_cc_owns_cwnd(pcb)) {
		ack->in_flight = tcp_pipe(pcb);
		pcb->cc->cong_control(pcb, ack);
		return;
	}
	if (pcb->flags & TF_INFR) {
		if (pcb->flags & TF_SACK)
			tcp_prr_ack(pcb, ack->delivered, safe);
	} else if (ack->acked != 0) {
		tcp_hystart(pcb, ack);
		pcb->cc->cong_avoid(pcb, ack);
	}
	tcp_cc_update_pacing(pcb);
}

void tcp_set_pacing(struct tcp_pcb *pcb, int on)
{
	pcb->pacing = !!on;
	if (!on && !tcp_cc_owns_cwnd(pcb))
		pcb->pacing_rate = 0;
	tcp_cc_update_pacing(pcb);
}

void tcp_set_max_pacing_rate(struct tcp_pcb *pcb, uint64_t bytes_per_s)
{
	pcb->max_pacing_rate = bytes_per_s;
}

/* Reno: slow start, then a segment per window acknowledged (RFC 3465
   2.1); half the window on a loss. */
static void reno_cong_avoid(struct tcp_pcb *pcb, const struct tcp_cc_ack *ack)
{
	if (!ack->cwnd_limited)
		return;
	if (pcb->cwnd < pcb->ssthresh) {
		tcp_cc_slow_start(pcb, ack);
		return;
	}
	TCP_WND_INC(pcb->bytes_acked, ack->acked);
	if (pcb->bytes_acked >= pcb->cwnd) {
		pcb->bytes_acked -= pcb->cwnd;
		TCP_WND_INC(pcb->cwnd, pcb->mss);
	}
}

static u32_t reno_ssthresh(struct tcp_pcb *pcb)
{
	return RTE_MIN(pcb->cwnd, pcb->snd_wnd) / 2;
}

const struct tcp_cc_ops tcp_cc_reno = {
	.name = "reno",
	.cong_avoid = reno_cong_avoid,
	.ssthresh = reno_ssthresh,
};
