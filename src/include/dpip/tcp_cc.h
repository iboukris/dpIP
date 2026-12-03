/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 */

/*
 * Pluggable TCP congestion control, after Linux's tcp_congestion_ops.
 *
 * The stack detects loss (RACK-TLP with SACK, duplicate ACKs without),
 * counts what is in flight, runs recovery (PRR, RFC 9937) and tells the
 * algorithm what happened; the algorithm opens the window on ACKs and
 * says how far it falls on a loss.  Its per-connection state lives in the
 * pcb (tcp_cc_priv(), TCP_CC_PRIV_SIZE bytes), so there is nothing to
 * allocate or free.
 *
 * An algorithm that models the path instead (BBR) sets cong_control: it
 * then gets every ACK with a delivery-rate sample, sets cwnd and
 * pcb->pacing_rate itself, in recovery too, and the stack leaves both
 * alone (no PRR, no window inflation without SACK).
 *
 * Built in: "reno" (RFC 5681 with byte counting, RFC 3465), "cubic"
 * (RFC 9438), the default, and "bbr" (BBR v1).  tcp_cc_register() adds
 * one to the calling lcore's instance; tcp_set_congestion_control()
 * (tcp.h) picks one per connection, and a listener's choice goes to the
 * connections it accepts.
 */

#ifndef DPIP_HDR_TCP_CC_H
#define DPIP_HDR_TCP_CC_H

#include "dpip/tcp.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Delivery rate (draft-cheng-iccrg-delivery-rate-estimation): over the
   time from when the newest segment this ACK delivered was sent to now,
   the bytes delivered in between.  interval_us 0: no valid sample. */
struct tcp_rate_sample {
	uint64_t prior_delivered;	/* pcb->delivered when it was sent */
	u32_t delivered;		/* bytes delivered since */
	u32_t interval_us;
	u8_t is_app_limited;	/* sent while the application left the
				   window unfilled: a lower bound only */
	/* the stack's own */
	uint64_t prior_us, xmit_us;
	u32_t send_elapsed_us;
};

/* What one ACK did. */
struct tcp_cc_ack {
	uint64_t now_us;	/* sys_now_us() */
	u32_t acked;		/* bytes newly acknowledged cumulatively */
	u32_t delivered;	/* acked plus newly SACKed */
	u32_t lost;		/* bytes newly found lost */
	u32_t in_flight;	/* the pipe afterwards (cong_control only) */
	u32_t rtt_us;		/* the RTT sample it gave; 0: none */
	u8_t cwnd_limited;	/* the window was full when it came: the
				   sender used it (RFC 7661), so it may grow */
	struct tcp_rate_sample rs;
};

enum tcp_cc_event {
	TCP_CC_EVENT_RTO,	/* the retransmission timer fired (after
				   ssthresh() on the first of an episode);
				   cwnd is one segment.  None before
				   ESTABLISHED */
	TCP_CC_EVENT_RECOVERY_END,	/* fast recovery, a probe-repaired loss
					   (cwnd is ssthresh again, unless
					   cong_control keeps it) or an RTO
					   episode is over */
	TCP_CC_EVENT_TX_START,	/* sending again after the flight drained */
	TCP_CC_EVENT_UNDO,	/* the last loss was not one (every resend was
				   D-SACKed): cwnd and ssthresh are back to
				   before it, unless cong_control keeps them */
};

struct tcp_cc_ops {
	const char *name;	/* at most TCP_CC_NAME_MAX - 1 characters */
	/* the connection starts using it: tcp_cc_priv() is zeroed */
	void (*init)(struct tcp_pcb *pcb);
	/* an ACK for new data outside recovery: open the window */
	void (*cong_avoid)(struct tcp_pcb *pcb, const struct tcp_cc_ack *ack);
	/* a loss -- recovery begins, a tail loss probe repaired one, or the
	   first RTO of an episode: the slow start threshold to fall to */
	u32_t (*ssthresh)(struct tcp_pcb *pcb);
	/* optional */
	void (*event)(struct tcp_pcb *pcb, enum tcp_cc_event ev);
	/* instead of cong_avoid, on every ACK: the whole window and the
	   pacing rate are the algorithm's (cong_avoid is not called) */
	void (*cong_control)(struct tcp_pcb *pcb, const struct tcp_cc_ack *ack);
};

#define TCP_CC_NAME_MAX 16
#define TCP_CC_MAX 8		/* algorithms per instance, built-ins included */

/* ERR_VAL if ops lacks a required hook or its name is taken or too long,
   ERR_MEM if the instance has TCP_CC_MAX algorithms already.  ops must
   outlive the instance. */
err_t tcp_cc_register(const struct tcp_cc_ops *ops);

static inline void *tcp_cc_priv(struct tcp_pcb *pcb)
{
	return pcb->cc_priv;
}

/* Slow start (RFC 5681 3.1) with byte counting (RFC 3465, L = 2 SMSS, one
   SMSS after an RTO), for cong_avoid() below ssthresh.  The first one is
   HyStart++ (RFC 9406): when a round's least RTT rises by an eighth of the
   last one's (4 to 16 ms), growth slows to a quarter, and after five such
   rounds slow start ends there, before the queue it builds overflows. */
void tcp_cc_slow_start(struct tcp_pcb *pcb, const struct tcp_cc_ack *ack);

#ifdef __cplusplus
}
#endif
#endif /* DPIP_HDR_TCP_CC_H */
