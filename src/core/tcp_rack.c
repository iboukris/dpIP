/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 */

/*
 * RACK-TLP (RFC 8985) for connections that negotiated SACK.
 *
 * RACK: a segment is lost once a segment sent after it has been delivered
 * (cumulatively acknowledged or SACKed) and more than an RTT plus a
 * reordering window has passed since it was sent -- time, not a count of
 * duplicate ACKs.  The reordering window is a quarter of the minimum RTT,
 * or nothing once three segments are SACKed or recovery is under way,
 * until reordering has been seen.  A lost segment goes back to unsent and
 * tcp_output() resends it; the first loss of an episode starts recovery.
 *
 * TLP: when the tail of a flight goes unanswered for about two RTTs, one
 * probe -- new data, or the last segment again -- draws an ACK whose SACK
 * blocks let RACK find the loss instead of waiting for the RTO.
 *
 * Both use pcb->xmit_timer, the reordering timeout before a probe.
 */

#include "dpip/opt.h"
#include "dpip/sys.h"
#include "dpip/tcp_cc.h"
#include "dpip/priv/tcp_priv.h"

#define TCP_XT_NONE 0
#define TCP_XT_REO  1		/* RACK reordering timeout */
#define TCP_XT_TLP  2		/* tail loss probe */

/* worst-case delayed ACK, added to the PTO when one segment is out */
#define TLP_DELACK_US (200U * 1000U)
#define TLP_MIN_US    (2U * 1000U)

static int sent_after(uint64_t t1, u32_t seq1, uint64_t t2, u32_t seq2)
{
	return t1 > t2 || (t1 == t2 && TCP_SEQ_GT(seq1, seq2));
}

void tcp_rack_delivered(struct tcp_pcb *pcb, const struct tcp_seg *seg,
			uint64_t now)
{
	u32_t end = rte_be_to_cpu_32(seg->tcphdr->sent_seq) + TCP_TCPLEN(seg);
	u32_t rtt;

	if (seg->xmit_us == 0)
		return;
	rtt = (u32_t)RTE_MIN(now - seg->xmit_us, (uint64_t)UINT32_MAX);
	/* an ACK for the original transmission of a resent segment would
	   look faster than any real round trip: not evidence of anything */
	if ((seg->flags & TF_SEG_REXMIT) && rtt < tcp_minwin_get(&pcb->min_rtt))
		return;
	if (sent_after(seg->xmit_us, end, pcb->rack_xmit_us, pcb->rack_end_seq)) {
		pcb->rack_xmit_us = seg->xmit_us;
		pcb->rack_end_seq = end;
		pcb->rack_rtt_us = rtt;
	}
	/* delivered below what was delivered already, never resent:
	   reordering, not loss.  Not after an RTO, which forgot what was
	   SACKed. */
	if (!(seg->flags & TF_SEG_REXMIT) && !(pcb->flags & TF_RTO) &&
	    TCP_SEQ_LT(end, pcb->rack_fack))
		pcb->rack_reo_seen = 1;
	if (TCP_SEQ_GT(end, pcb->rack_fack))
		pcb->rack_fack = end;
}

static u32_t rack_reo_wnd(const struct tcp_pcb *pcb)
{
	uint64_t quarter = tcp_minwin_get(&pcb->min_rtt) / 4;

	if (!pcb->rack_reo_seen &&
	    ((pcb->flags & (TF_INFR | TF_RTO)) || pcb->sacked_segs >= 3))
		return 0;
	return (u32_t)RTE_MIN(quarter * pcb->rack_reo_mult, (uint64_t)pcb->srtt_us);
}

/* RFC 8985 6.2 step 4: a D-SACK says a resend was needless -- the
   reordering window was too tight -- and widens it by a quarter of the
   minimum RTT, once per round; sixteen recoveries without one narrow it
   back. */
void tcp_rack_dsack(struct tcp_pcb *pcb, int dsack)
{
	if (pcb->rack_dsack_round_on && TCP_SEQ_GEQ(pcb->lastack, pcb->rack_dsack_round))
		pcb->rack_dsack_round_on = 0;
	if (dsack && !pcb->rack_dsack_round_on) {
		if (pcb->rack_reo_mult < UINT8_MAX)
			pcb->rack_reo_mult++;
		pcb->rack_dsack_round = pcb->snd_nxt;
		pcb->rack_dsack_round_on = 1;
		pcb->rack_reo_persist = 16;
	}
}

/* fast or RTO recovery is over */
void tcp_rack_recovery_end(struct tcp_pcb *pcb)
{
	if (pcb->rack_reo_persist != 0 && --pcb->rack_reo_persist == 0)
		pcb->rack_reo_mult = 1;
}

/* RFC 8985 6.3: on an RTO the first segment out is lost, and those sent
   an RTT and a reordering window ago; what the peer SACKed stays
   delivered and is not resent.  Returns the segments taken off unacked,
   in sequence order.  Without SACK, or if the peer reneged (its
   cumulative ACK stopped at a segment it had SACKed), all of them. */
struct tcp_seg *tcp_rack_rto_lost(struct tcp_pcb *pcb)
{
	struct tcp_seg *seg, **link, *first = pcb->unacked, *lost = NULL, **tail = &lost;
	uint64_t now = sys_now_us(), age;

	if (!(pcb->flags & TF_SACK) || first == NULL || (first->flags & TF_SEG_SACKED)) {
		for (seg = pcb->unacked; seg != NULL; seg = seg->next)
			seg->flags &= ~(TF_SEG_SACKED | TF_SEG_RETX);
		lost = pcb->unacked;
		pcb->unacked = pcb->unacked_tail = NULL;
		pcb->unacked_bytes = pcb->sacked_bytes = 0;
		pcb->sacked_segs = pcb->rexmit_segs = 0;
		return lost;
	}
	age = (uint64_t)pcb->rack_rtt_us + rack_reo_wnd(pcb);
	for (link = &pcb->unacked; (seg = *link) != NULL;) {
		if (!(seg->flags & TF_SEG_SACKED) &&
		    (seg == first || now - seg->xmit_us >= age)) {
			*link = seg->next;
			tcp_unacked_out(pcb, seg);
			seg->next = NULL;
			*tail = seg;
			tail = &seg->next;
		} else {
			link = &seg->next;
		}
	}
	return lost;
}

static void rack_arm(struct tcp_pcb *pcb, u8_t mode, uint64_t us)
{
	pcb->xmit_timer_mode = mode;
	dpip_timer_arm_us(&pcb->xmit_timer, us);
}

/* RFC 8985 6.2 step 5, and the timer for what is not lost yet.  The
   bytes found lost. */
u32_t tcp_rack_detect_loss(struct tcp_pcb *pcb)
{
	struct tcp_seg *seg, **link, **ins = &pcb->unsent;
	uint64_t now = sys_now_us(), timeout = 0;
	u32_t lost = 0;
	u32_t reo;

	if (!(pcb->flags & TF_SACK) || pcb->rack_xmit_us == 0)
		return 0;
	reo = rack_reo_wnd(pcb);
	for (link = &pcb->unacked; (seg = *link) != NULL;) {
		u32_t end = rte_be_to_cpu_32(seg->tcphdr->sent_seq) + TCP_TCPLEN(seg);
		uint64_t deadline = seg->xmit_us + pcb->rack_rtt_us + reo;

		if (seg->flags & TF_SEG_SACKED) {
			link = &seg->next;
			continue;
		}
		if (!sent_after(pcb->rack_xmit_us, pcb->rack_end_seq, seg->xmit_us, end)) {
			/* nothing resent in flight: the list is in the order it
			   was sent, and the rest went out later still */
			if (pcb->rexmit_segs == 0)
				break;
			link = &seg->next;
			continue;
		}
		if (deadline > now) {
			timeout = RTE_MAX(timeout, deadline - now);
			link = &seg->next;
			continue;
		}
		/* lost: back to unsent, in sequence order, to be resent; the
		   lost come in order, so each search starts after the last */
		*link = seg->next;
		tcp_unacked_out(pcb, seg);
		ins = tcp_seg_insert(ins, seg);
		lost += RTE_MAX(seg->len, (u16_t)1);
	}
	/* one congestion response per episode; an RTO's was its own */
	if (lost > 0 && !(pcb->flags & (TF_INFR | TF_RTO)))
		tcp_cc_enter_recovery(pcb);
	if (timeout > 0)
		rack_arm(pcb, TCP_XT_REO, timeout);
	else if (pcb->xmit_timer_mode == TCP_XT_REO)
		tcp_xmit_timer_stop(pcb);
	return lost;
}

void tcp_xmit_timer_stop(struct tcp_pcb *pcb)
{
	pcb->xmit_timer_mode = TCP_XT_NONE;
	dpip_timer_stop(&pcb->xmit_timer);
}

/* RFC 8985 7.2: after a transmission or an ACK, with the flight still
   out and nothing else pending, a probe in about two RTTs. */
void tcp_tlp_schedule(struct tcp_pcb *pcb)
{
	uint64_t pto;
	int rem;

	if (pcb->unacked == NULL) {
		tcp_xmit_timer_stop(pcb);
		return;
	}
	if (pcb->xmit_timer_mode == TCP_XT_REO)
		return;		/* RACK's timer comes first */
	/* one probe at a time; none in recovery, nor once SACK shows a
	   hole: RACK's case */
	if (!(pcb->flags & TF_SACK) || (pcb->flags & (TF_INFR | TF_RTO)) ||
	    pcb->tlp_out || pcb->srtt_us == 0 ||
	    pcb->sacked_segs != 0 || !tcp_sending_state(pcb))
		goto none;
	pto = 2ULL * pcb->srtt_us;
	if (pcb->unacked->next == NULL)
		pto += TLP_DELACK_US;
	pto = RTE_MAX(pto, (uint64_t)TLP_MIN_US);
	/* not past the RTO, whose next tick may come at once */
	rem = pcb->rto - RTE_MAX(pcb->rtime, (s16_t)0) - 1;
	if (rem > 0)
		pto = RTE_MIN(pto, (uint64_t)rem * TCP_SLOW_INTERVAL * 1000U);
	rack_arm(pcb, TCP_XT_TLP, pto);
	return;
none:
	if (pcb->xmit_timer_mode == TCP_XT_TLP)
		tcp_xmit_timer_stop(pcb);
}

/* The probe: new data if there is some the peer's window takes, else the
   last segment sent, whatever the congestion window says. */
static void tlp_send_probe(struct tcp_pcb *pcb)
{
	struct tcp_seg *seg, **link, *last;
	u32_t cwnd = pcb->cwnd;
	u8_t limited = pcb->cwnd_limited;
	tcpflags_t nodelay = pcb->flags & TF_NODELAY;

	pcb->tlp_retrans = pcb->unsent == NULL ||
	    rte_be_to_cpu_32(pcb->unsent->tcphdr->sent_seq) - pcb->lastack +
	    pcb->unsent->len > pcb->snd_wnd;
	if (pcb->tlp_retrans) {
		for (link = &pcb->unacked; (*link)->next != NULL; link = &(*link)->next)
			;
		last = *link;
		*link = NULL;
		tcp_unacked_out(pcb, last);
		last->next = pcb->unsent;
		pcb->unsent = last;
	}
	seg = pcb->unsent;
	/* room for exactly the probe, Nagle or not */
	pcb->cwnd = tcp_pipe(pcb) + seg->len;
	tcp_set_flags(pcb, TF_NODELAY);
	pcb->tlp_out = 1;	/* no other probe until this one is answered */
	tcp_output(pcb);
	pcb->cwnd = cwnd;
	pcb->cwnd_limited = limited;	/* tcp_output() judged the probe's window */
	if (!nodelay)
		tcp_clear_flags(pcb, TF_NODELAY);
	pcb->tlp_high_seq = pcb->snd_nxt;
	pcb->rtime = 0;	/* the RTO, not another probe, is next */
	pcb->stats.tlps++;
}

static void tcp_xmit_timer_fired(void *arg)
{
	struct tcp_pcb *pcb = arg;
	u8_t mode = pcb->xmit_timer_mode;

	pcb->xmit_timer_mode = TCP_XT_NONE;
	if (!tcp_sending_state(pcb) || pcb->unacked == NULL)
		return;
	if (mode == TCP_XT_REO) {
		/* the window stays: the lost go in the room they left, as in Linux */
		tcp_rack_detect_loss(pcb);
		tcp_output(pcb);
		tcp_tlp_schedule(pcb);
	} else if (mode == TCP_XT_TLP) {
		/* armed before a SACK showed a hole or recovery began (a pure
		   SACK ACK leaves the timer be): RACK's case now, not a probe's */
		if ((pcb->flags & (TF_INFR | TF_RTO)) || pcb->sacked_segs != 0)
			return;
		tlp_send_probe(pcb);
	}
}

void tcp_xmit_timer_init(struct tcp_pcb *pcb)
{
	pcb->xmit_timer_mode = TCP_XT_NONE;
	dpip_timer_init(&pcb->xmit_timer, tcp_xmit_timer_fired, pcb);
}

/* RFC 8985 7.4.2: how the probe episode ends.  A probe that was new
   data, or a resend the peer reports as a duplicate (D-SACK, or a plain
   duplicate ACK), repaired nothing.  A resend acknowledged with more than
   itself repaired a loss, and that costs the congestion response a fast
   recovery would have. */
void tcp_tlp_process_ack(struct tcp_pcb *pcb, u32_t ackno, const u32_t *dsack_right,
			 int pure_dupack)
{
	if (!pcb->tlp_out || TCP_SEQ_LT(ackno, pcb->tlp_high_seq))
		return;
	if (!pcb->tlp_retrans ||
	    (dsack_right != NULL && *dsack_right == pcb->tlp_high_seq) ||
	    pure_dupack) {
		pcb->tlp_out = 0;
	} else if (TCP_SEQ_GT(ackno, pcb->tlp_high_seq)) {
		pcb->tlp_out = 0;
		tcp_cc_loss(pcb);
		if (!tcp_cc_owns_cwnd(pcb))
			pcb->cwnd = pcb->ssthresh;
		/* over at once (Linux's CWR): BBR keeps its window */
		if (pcb->cc->event != NULL)
			pcb->cc->event(pcb, TCP_CC_EVENT_RECOVERY_END);
	}
}
