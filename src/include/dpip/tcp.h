/**
 * @file
 * TCP API, called on the lcore that owns the instance (as everything
 * in the stack: there is no locking)<br>
 * See also @ref tcp_raw
 */

/*
 * Copyright (c) 2001-2004 Swedish Institute of Computer Science.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT
 * SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY
 * OF SUCH DAMAGE.
 *
 * This file is part of the dpIP TCP/IP stack.
 *
 * Author: Adam Dunkels <adam@sics.se>
 *
 */
#ifndef DPIP_HDR_TCP_H
#define DPIP_HDR_TCP_H

#include "dpip/opt.h"

#include "dpip/pbuf.h"
#include "dpip/ip.h"
#include "dpip/icmp.h"
#include "dpip/err.h"
#include "dpip/ip6.h"
#include "dpip/ip6_addr.h"
#include "dpip/timeouts.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef u32_t tcpwnd_size_t;

enum tcp_state {
	CLOSED = 0,
	LISTEN = 1,
	SYN_SENT = 2,
	SYN_RCVD = 3,
	ESTABLISHED = 4,
	FIN_WAIT_1 = 5,
	FIN_WAIT_2 = 6,
	CLOSE_WAIT = 7,
	CLOSING = 8,
	LAST_ACK = 9,
	TIME_WAIT = 10
};

/* Flags for "apiflags" parameter in tcp_write */
#define TCP_WRITE_FLAG_COPY 0x01
#define TCP_WRITE_FLAG_MORE 0x02

struct tcp_pcb;

/** Function prototype for tcp accept callback functions. Called when a new
 * connection can be accepted on a listening pcb.
 *
 * @param arg Additional argument to pass to the callback function (@see tcp_arg())
 * @param newpcb The new connection pcb; NULL with err ERR_MEM when a SYN
 *            was dropped for want of a control block
 * @param err An error code if there has been an error accepting.
 *            Only return ERR_ABRT if you have called tcp_abort from within the
 *            callback function!
 */
typedef err_t(*tcp_accept_fn) (void *arg, struct tcp_pcb * newpcb, err_t err);

/** Function prototype for tcp receive callback functions. Called when data has
 * been received.
 *
 * @param arg Additional argument to pass to the callback function (@see tcp_arg())
 * @param tpcb The connection pcb which received data
 * @param p The received data, the callback's to free whatever it returns
 *          (NULL: the peer closed its side)
 * @param err An error code if there has been an error receiving
 *            Only return ERR_ABRT if you have called tcp_abort from within the
 *            callback function!
 */
typedef err_t(*tcp_recv_fn) (void *arg, struct tcp_pcb * tpcb,
			     struct rte_mbuf * p, err_t err);

/** Function prototype for tcp sent callback functions. Called when sent data has
 * been acknowledged by the remote side. Use it to free corresponding resources.
 * This also means that the pcb has now space available to send new data.
 *
 * @param arg Additional argument to pass to the callback function (@see tcp_arg())
 * @param tpcb The connection pcb for which data has been acknowledged
 * @param len The amount of bytes acknowledged
 * @return ERR_OK: try to send some data by calling tcp_output
 *            Only return ERR_ABRT if you have called tcp_abort from within the
 *            callback function!
 */
typedef err_t(*tcp_sent_fn) (void *arg, struct tcp_pcb * tpcb, u32_t len);

/** Function prototype for tcp poll callback functions. Called periodically as
 * specified by @see tcp_poll.
 *
 * @param arg Additional argument to pass to the callback function (@see tcp_arg())
 * @param tpcb tcp pcb
 * @return ERR_OK: try to send some data by calling tcp_output
 *            Only return ERR_ABRT if you have called tcp_abort from within the
 *            callback function!
 */
typedef err_t(*tcp_poll_fn) (void *arg, struct tcp_pcb * tpcb);

/** Function prototype for tcp error callback functions. Called when the pcb
 * receives a RST or is unexpectedly closed for any other reason.
 *
 * @note The corresponding pcb is already freed when this callback is called!
 *
 * @param arg Additional argument to pass to the callback function (@see tcp_arg())
 * @param err Error code to indicate why the pcb has been closed
 *            ERR_ABRT: aborted through tcp_abort or by a TCP timer
 *            ERR_RST: the connection was reset by the remote host
 *            ERR_CLSD: ended both ways, after tcp_shutdown() of the send
 *            side only (see there)
 */
typedef void (*tcp_err_fn)(void *arg, err_t err);

/** Function prototype for tcp connected callback functions. Called when a pcb
 * is connected to the remote side after initiating a connection attempt by
 * calling tcp_connect().
 *
 * @param arg Additional argument to pass to the callback function (@see tcp_arg())
 * @param tpcb The connection pcb which is connected
 * @param err always ERR_OK
 *            Only return ERR_ABRT if you have called tcp_abort from within the
 *            callback function!
 *
 * @note When a connection attempt fails, the error callback is currently called!
 */
typedef err_t(*tcp_connected_fn) (void *arg, struct tcp_pcb * tpcb, err_t err);

/* A windowed minimum: the window is cut in four, each slot holds the least
   sample of its quarter, and the minimum is the least slot still inside. */
struct tcp_minwin {
	u32_t start_ms;		/* when the current slot began */
	u32_t slot[4];
	u8_t cur;
};

/** SACK ranges to include in ACK packets.
 * SACK entry is invalid if left==right. */
struct tcp_sack_range {
  /** Left edge of the SACK: the first acknowledged sequence number. */
	u32_t left;
  /** Right edge of the SACK: the last acknowledged sequence number +1 (so first NOT acknowledged). */
	u32_t right;
};

typedef u16_t tcpflags_t;
#define TCP_ALLFLAGS 0xffffU

/* per-connection state of the congestion control algorithm (tcp_cc.h) */
#define TCP_CC_PRIV_SIZE 192
struct tcp_cc_ops;

/** the TCP protocol control block */
struct tcp_pcb {
/** common PCB members */
	IP_PCB;

  /** protocol specific PCB members */
	TAILQ_ENTRY(tcp_pcb) next;	/* for the linked list */
	TAILQ_ENTRY(tcp_pcb) half_open;	/* SYN_RCVD, oldest first */

	void *callback_arg;
	enum tcp_state state;	/* TCP state */
	u8_t recv_flags;

	/* ports are in host byte order */
	u16_t local_port;
	u16_t remote_port;

	tcpflags_t flags;
#define TF_ACK_DELAY   0x01U	/* Delayed ACK. */
#define TF_ACK_NOW     0x02U	/* Immediate ACK. */
#define TF_INFR        0x04U	/* In fast recovery. */
#define TF_CLOSEPEND   0x08U	/* If this is set, tcp_close failed to enqueue the FIN (retried in tcp_tmr) */
#define TF_RXCLOSED    0x10U	/* rx closed by tcp_shutdown */
#define TF_FIN         0x20U	/* Connection was closed locally (FIN segment enqueued). */
#define TF_NODELAY     0x40U	/* Disable Nagle algorithm */
#define TF_NAGLEMEMERR 0x80U	/* nagle enabled, memerr, try to output to prevent delayed ACK to happen */
#define TF_WND_SCALE   0x0100U	/* Window Scale option enabled */
#define TF_TIMESTAMP   0x0400U	/* Timestamp option enabled */
#define TF_RTO         0x0800U	/* RTO timer has fired, in-flight data moved to unsent and being retransmitted */
#define TF_SACK        0x1000U	/* Selective ACKs enabled */

	/* the rest of the fields are in host byte order
	   as we have to do some math with them */

	/* Timers */
	u8_t polltmr, pollinterval;
	u8_t last_timer;
	u32_t tmr;

	/* receiver variables */
	u32_t rcv_nxt;		/* next seqno expected */
	tcpwnd_size_t rcv_wnd;	/* receiver window available */
	tcpwnd_size_t rcv_ann_wnd;	/* receiver window to announce */
	u32_t rcv_ann_right_edge;	/* announced right edge of window, as the peer computes it */

	/* SACK ranges to include in ACK packets (entry is invalid if left==right) */
	struct tcp_sack_range rcv_sacks[DPIP_TCP_MAX_SACK_NUM];
#define DPIP_TCP_SACK_VALID(pcb, idx) ((pcb)->rcv_sacks[idx].left != (pcb)->rcv_sacks[idx].right)

	/* Retransmission timer. */
	s16_t rtime;

	u16_t mss;		/* maximum segment size */

	/* RTT (round trip time) estimation variables */
	/* RTT (RFC 6298) from every ACK, timed by the send time of the newest
	   segment it acknowledges that was sent once (Karn) */
	u32_t srtt_us;		/* 0: no sample yet */
	u32_t rttvar_us;
	struct tcp_minwin min_rtt;	/* least RTT over TCP_MIN_RTT_WIN_MS */
	struct {		/* for tcp_get_info() */
		uint64_t sent, retrans, acked, received;	/* bytes */
		u32_t segs_retrans, recoveries, timeouts, tlps, undos;
	} stats;

	s16_t rto;		/* retransmission time-out (in ticks of TCP_SLOW_INTERVAL),
				   doubled by each timeout until an RTT sample */
	u8_t nrtx;		/* number of retransmissions */

	/* fast retransmit/recovery */
	u8_t dupacks;
	u32_t lastack;		/* Highest acknowledged seqno. */

	/* congestion avoidance/control variables */
	tcpwnd_size_t cwnd;
	tcpwnd_size_t ssthresh;
	u8_t cwnd_limited;	/* the window was full at the last output */
	struct {		/* HyStart++ (RFC 9406), tcp_cc.c */
		u32_t window_end;	/* the round ends when this is acked */
		u32_t last_min_rtt, cur_min_rtt;	/* microseconds */
		u32_t css_baseline;
		u8_t samples, css_rounds, state, started;
	} hystart;
	const struct tcp_cc_ops *cc;	/* tcp_cc.h */
	uint64_t cc_priv[TCP_CC_PRIV_SIZE / sizeof(uint64_t)];
	uint64_t delivered;	/* bytes acknowledged or SACKed, each once */
	/* delivery-rate sampling (tcp_rate.c) */
	uint64_t delivered_us;	/* when delivered last grew */
	uint64_t first_send_us;	/* send time of the newest delivered */
	uint64_t app_limited;	/* delivered at the end of an application-
				   limited stretch; 0: not limited */
	uint64_t delivery_rate;	/* bytes/s, the last valid sample */
	/* pacing: segments leave no faster than this many bytes/s */
	uint64_t pacing_rate;	/* the algorithm's; 0: unpaced */
	uint64_t max_pacing_rate;	/* the application's cap; 0: none */
	uint64_t next_send_us;	/* earliest departure of the next one */
	uint64_t next_send_frac;	/* its part below a microsecond, times the rate */
	u8_t pacing;		/* pace cwnd-based algorithms (tcp_set_pacing) */
	struct dpip_timer pace_timer;
	uint64_t pace_armed_us;	/* the next_send_us it was armed for */
	/* undo of a spurious recovery (RFC 3708): the window before it, and
	   how many of its resends no D-SACK has reported needless yet */
	u32_t undo_cwnd, undo_ssthresh, undo_marker, undo_end;
	u32_t undo_lo, undo_hi;	/* the range its resends covered */
	u16_t undo_retrans;
	u8_t undo_on, undo_end_on;
	/* proportional rate reduction (RFC 9937) during SACK recovery */
	u32_t prr_delivered, prr_out, prr_recover_fs;

	/* first byte following last rto byte */
	u32_t rto_end;
	/* fast recovery: snd_nxt when it began, which an ACK must reach to
	   end it (RFC 6582) */
	u32_t recover;
	/* RACK-TLP (RFC 8985): the most recently sent segment delivered, the
	   highest delivered, whether reordering was seen; a tail loss probe
	   out up to tlp_high_seq; the timer for both (tcp_rack.c) */
	uint64_t rack_xmit_us;
	u32_t rack_end_seq, rack_rtt_us, rack_fack;
	u8_t rack_reo_seen;
	u8_t rack_reo_mult;	/* reo_wnd in quarters of min_RTT; grows on D-SACK */
	u8_t rack_reo_persist;	/* recoveries before it falls back to 1 */
	u8_t rack_dsack_round_on;
	u32_t rack_dsack_round;	/* one growth per round: until this is acked */
	u8_t tlp_out, tlp_retrans;
	u8_t xmit_timer_mode;
	u32_t tlp_high_seq;
	struct dpip_timer xmit_timer;

	/* sender variables */
	u32_t snd_nxt;		/* next new seqno to be sent */
	u32_t snd_wl1, snd_wl2;	/* Sequence and acknowledgement numbers of last
				   window update. */
	u32_t snd_lbb;		/* Sequence number of next byte to be buffered. */
	tcpwnd_size_t snd_wnd;	/* sender window */
	tcpwnd_size_t snd_wnd_max;	/* the maximum sender window announced by the remote host */

	tcpwnd_size_t snd_buf;	/* Available buffer space for sending (in bytes). */
#define TCP_SNDQUEUELEN_OVERFLOW (0xffffU-3)
	u16_t snd_queuelen;	/* Number of pbufs currently in the send buffer. */

	tcpwnd_size_t bytes_acked;

	/* These are ordered by sequence number: */
	struct tcp_seg *unsent;	/* Unsent (queued) segments. */
	struct tcp_seg *unacked;	/* Sent but unacknowledged segments. */
	/* Where each list ends, when known (NULL: walk it): tcp_write() and
	   tcp_output() append without a walk.  One that is set is on its
	   list. */
	struct tcp_seg *unsent_tail, *unacked_tail;
	/* over unacked: data bytes, and those and segments SACKed -- the
	   pipe without a walk (tcp_unacked_in/out, tcp_seg_sack) -- and the
	   segments sent more than once: with none, unacked is in the order
	   it was sent */
	u32_t unacked_bytes, sacked_bytes;
	u16_t sacked_segs, rexmit_segs;
	struct tcp_seg *ooseq;	/* Received out of sequence segments. */
	u16_t ooseq_mbufs;	/* the mbufs they hold, counted as they come and go */

	/* Function to be called when more send buffer space is available. */
	tcp_sent_fn sent;
	/* Function to be called when (in-sequence) data has arrived. */
	tcp_recv_fn recv;
	/* Function to be called when a connection has been set up. */
	tcp_connected_fn connected;
	/* Function which is called periodically. */
	tcp_poll_fn poll;
	/* Function to be called whenever a fatal error occurs. */
	tcp_err_fn errf;
	/* LISTEN: function to call when a connection has been set up. */
	tcp_accept_fn accept;
	/* SYN_RCVD: the listener the connection will be accepted on */
	struct tcp_pcb *listener;

	u32_t ts_lastacksent;
	u32_t ts_recent;

	/* idle time before KEEPALIVE is sent */
	u32_t keep_idle;
	u32_t keep_intvl;
	u32_t keep_cnt;

	/* Persist timer counter */
	u8_t persist_cnt;
	/* Persist timer back-off */
	u8_t persist_backoff;
	/* Number of persist probes */
	u8_t persist_probe;

	/* KEEPALIVE counter */
	u8_t keep_cnt_sent;

	u8_t snd_scale;
	u8_t rcv_scale;
};

/* Application program's interface: */
struct tcp_pcb *tcp_new(void);
struct tcp_pcb *tcp_new_ip_type(u8_t type);

void tcp_arg(struct tcp_pcb *pcb, void *arg);
void tcp_recv(struct tcp_pcb *pcb, tcp_recv_fn recv);
void tcp_sent(struct tcp_pcb *pcb, tcp_sent_fn sent);
void tcp_err(struct tcp_pcb *pcb, tcp_err_fn err);
void tcp_accept(struct tcp_pcb *pcb, tcp_accept_fn accept);
void tcp_poll(struct tcp_pcb *pcb, tcp_poll_fn poll, u8_t interval);

#define          tcp_set_flags(pcb, set_flags)     do { (pcb)->flags = (tcpflags_t)((pcb)->flags |  (set_flags)); } while(0)
#define          tcp_clear_flags(pcb, clr_flags)   do { (pcb)->flags = (tcpflags_t)((pcb)->flags & (tcpflags_t)(~(clr_flags) & TCP_ALLFLAGS)); } while(0)
#define          tcp_is_flag_set(pcb, flag)        (((pcb)->flags & (flag)) != 0)

/** @ingroup tcp_raw */
#define          tcp_sndbuf(pcb)          ((pcb)->snd_buf)
/** @ingroup tcp_raw */
#define          tcp_sndqueuelen(pcb)     ((pcb)->snd_queuelen)
/** @ingroup tcp_raw */
#define          tcp_nagle_disable(pcb)   tcp_set_flags(pcb, TF_NODELAY)
/** @ingroup tcp_raw */
#define          tcp_nagle_enable(pcb)    tcp_clear_flags(pcb, TF_NODELAY)
/** @ingroup tcp_raw */
#define          tcp_nagle_disabled(pcb)  tcp_is_flag_set(pcb, TF_NODELAY)

/* The application took len bytes the recv callback gave it: the window
   reopens by that much.  One delivery can exceed 64 KB (out-of-order data
   joined to what filled the gap), hence 32 bits. */
void tcp_recved(struct tcp_pcb *pcb, u32_t len);

/* A snapshot of a connection, after Linux's TCP_INFO. */
struct tcp_conn_info {
	enum tcp_state state;
	u16_t mss;			/* send MSS, options included */
	u8_t snd_wscale, rcv_wscale;	/* 0 without window scaling */
	u8_t sack, timestamps;		/* negotiated */
	u8_t in_recovery;		/* fast recovery under way */
	u32_t srtt_us, rttvar_us;	/* 0 before the first sample */
	u32_t min_rtt_us;		/* over TCP_MIN_RTT_WIN_MS */
	u32_t rto_ms;			/* current, backoff included */
	u32_t cwnd, ssthresh;		/* bytes */
	u32_t snd_wnd, rcv_wnd;		/* peer's, ours */
	u32_t in_flight;		/* sent, not acknowledged, SACKed or lost (bytes) */
	u32_t unsent;			/* queued, not sent yet (bytes) */
	uint64_t bytes_sent;		/* first transmissions */
	uint64_t bytes_retrans;
	uint64_t bytes_acked;
	uint64_t bytes_received;	/* handed to the recv callback */
	u32_t segs_retrans;
	u32_t recoveries;		/* fast recoveries entered */
	u32_t timeouts;			/* RTOs */
	u32_t tlps;			/* tail loss probes sent */
	u32_t undos;			/* recoveries found spurious and undone */
	u8_t reordering;		/* the peer was seen to reorder */
	const char *cc;			/* congestion control algorithm */
	uint64_t pacing_rate;		/* bytes/s in force; 0: unpaced */
	uint64_t delivery_rate;		/* bytes/s, the last valid sample */
	u8_t app_limited;		/* the application leaves the window unfilled */
};

void tcp_get_info(const struct tcp_pcb *pcb, struct tcp_conn_info *info);

/* Congestion control by name: "reno", "cubic" (the default), "bbr" or one
   registered with tcp_cc_register() (tcp_cc.h).  On a listener it goes to
   every connection accepted there; on a connection it takes over at once,
   from the current window.  ERR_VAL for an unknown name. */
err_t tcp_set_congestion_control(struct tcp_pcb *pcb, const char *name);
const char *tcp_get_congestion_control(const struct tcp_pcb *pcb);
/* The calling lcore's instance's choice for new pcbs. */
err_t tcp_set_default_congestion_control(const char *name);
const char *tcp_get_default_congestion_control(void);

/* Pacing: segments leave spread over time at the pacing rate instead of
   in bursts as ACKs open the window.  BBR always paces; with reno or cubic
   tcp_set_pacing() turns it on, at twice the window per RTT in slow start
   and 1.2 times after (as Linux).  tcp_set_max_pacing_rate() caps the
   rate whatever the algorithm (bytes/s, 0 for none), which also paces a
   connection that would not be.  Accepted connections inherit both. */
void tcp_set_pacing(struct tcp_pcb *pcb, int on);
void tcp_set_max_pacing_rate(struct tcp_pcb *pcb, uint64_t bytes_per_s);

/* Keepalive: once the connection has been idle for idle_ms, a probe every
   intvl_ms (at least 500); after cnt (1..255) of them unanswered the
   connection is reset and the err callback runs.  idle_ms 0 turns
   keepalive off (the default).
   Connections accepted on a listener inherit its keepalive and Nagle
   settings. */
void tcp_set_keepalive(struct tcp_pcb *pcb, u32_t idle_ms, u32_t intvl_ms,
		       u32_t cnt);
err_t tcp_bind(struct tcp_pcb *pcb, const ip_addr_t * ipaddr, u16_t port);
void tcp_bind_netif(struct tcp_pcb *pcb, const struct netif *netif);
err_t tcp_connect(struct tcp_pcb *pcb, const ip_addr_t * ipaddr,
		  u16_t port, tcp_connected_fn connected);

err_t tcp_listen(struct tcp_pcb *pcb);

void tcp_abort(struct tcp_pcb *pcb);
/* tcp_close(), like tcp_shutdown() of both sides, hands the pcb to the
   stack, which frees it when the connection has ended.  After
   tcp_shutdown(pcb, 0, 1) it is still the application's, to receive on
   and to tcp_close().  One never closed is freed all the same once both
   FINs are acknowledged -- at once from LAST-ACK; from TIME-WAIT after
   2 MSL, or earlier for a SYN that reopens the connection or for want of
   a control block -- and the err callback says so with ERR_CLSD. */
err_t tcp_close(struct tcp_pcb *pcb);
err_t tcp_shutdown(struct tcp_pcb *pcb, int shut_rx, int shut_tx);

/* Queue len bytes, copied, for sending: all of them, or ERR_MEM when they
   exceed tcp_sndbuf() or the segment queue is full (retry from the sent
   callback).  tcp_output() sends.  ERR_CONN in SYN-SENT, before the
   SYN-ACK settles the MSS and options: write from the connected callback. */
err_t tcp_write(struct tcp_pcb *pcb, const void *dataptr, u32_t len,
		u8_t apiflags);


err_t tcp_output(struct tcp_pcb *pcb);

#ifdef __cplusplus
}
#endif
#endif				/* DPIP_HDR_TCP_H */
