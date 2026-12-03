/**
 * @file
 * Transmission Control Protocol, incoming traffic
 *
 * The input processing functions of the TCP layer.
 *
 * These functions are generally called in the order (ip_input() ->)
 * tcp_input() -> * tcp_process() -> tcp_receive() (-> application).
 *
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

#include "dpip/opt.h"
#include "dpip/sys.h"
#include "dpip/tcp_cc.h"

#include "dpip/priv/tcp_priv.h"
#include "dpip/ip_addr.h"
#include "dpip/netif.h"
#include "dpip/memp.h"
#include "dpip/inet_chksum.h"
#include "dpip/stats.h"
#include "dpip/ip6.h"
#include "dpip/ip6_addr.h"
#include "dpip/nd6.h"

#include <string.h>

/* Initial window, RFC 6928 3: min(IW * MSS, max(2 * MSS, IW * 1460)) */
#define DPIP_TCP_CALC_INITIAL_CWND(mss) \
	((tcpwnd_size_t)RTE_MIN(TCP_INIT_CWND_SEGS * (u32_t)(mss), \
				RTE_MAX(2U * (mss), TCP_INIT_CWND_SEGS * 1460U)))

/* Per-segment input state, set by tcp_input(). */
struct tcp_in_ctx {
	struct tcp_seg inseg;
	struct tcp_hdr *tcphdr;
	/* the options up to the first malformed one */
	u8_t has_mss, has_ws, has_ts, sack_perm;
	u8_t ws;
	u16_t mss;
	u32_t tsval;
	u32_t seqno;
	u32_t ackno;
	tcpwnd_size_t recv_acked;
	/* RTT: the send time of the newest segment this ACK acknowledges
	   cumulatively, and of the newest it SACKs, sent once (Karn); 0:
	   none.  The first is void if the ACK covers a resent segment too:
	   it came for the resend, and the rest had waited behind the hole. */
	uint64_t rtt_xmit_us, sack_xmit_us;
	u8_t rexmit_acked;
	u16_t tcplen;
	u8_t flags;
	struct rte_mbuf *recv_data;
	/* SACK blocks of this segment (RFC 2018), if the peer uses them */
	u8_t nsacks;
	struct {
		u32_t left, right;
	} sacks[4];
	u32_t dsack_right;	/* right edge of a D-SACK block; valid if dsack */
	u8_t dsack;
	u32_t acked;		/* bytes this ACK acknowledged cumulatively */
	u32_t delivered;	/* those and the ones it SACKed, each once */
	uint64_t now_us;	/* when the ACK is processed */
	struct tcp_rate_sample rs;
	u8_t was_syn;		/* a SYN trimmed off since: the window is unscaled */
	u8_t reopen;		/* a SYN reopening a TIME-WAIT connection */
	u32_t reopen_iss;	/* the ISN then: above the old one's */
};

/* seg reached the peer: cumulatively acknowledged or SACKed, whichever
   came first */
static void tcp_seg_delivered(struct tcp_pcb *pcb, struct tcp_in_ctx *ctx,
			      const struct tcp_seg *seg)
{
	ctx->delivered += seg->len;
	tcp_rate_delivered(pcb, &ctx->rs, seg, ctx->now_us);
	tcp_rack_delivered(pcb, seg, ctx->now_us);
}

/* Forward declarations. */
static err_t tcp_process(struct tcp_pcb *pcb, struct ip_data *ip_data_p,
			 struct tcp_in_ctx *ctx);
static void tcp_receive(struct tcp_pcb *pcb, struct ip_data *ip_data_p,
			struct tcp_in_ctx *ctx);
static void tcp_parseopt(struct tcp_in_ctx *ctx, const u8_t *o, u16_t n);
static void tcp_applyopt(struct tcp_pcb *pcb, const struct tcp_in_ctx *ctx);

static void tcp_listen_input(struct tcp_pcb *pcb, struct netif *inp,
			     struct ip_data *ip_data_p, struct tcp_in_ctx *ctx);
static void tcp_timewait_input(struct tcp_pcb *pcb, struct ip_data *ip_data_p,
			       struct tcp_in_ctx *ctx);
static int tcp_timewait_reopen(const struct tcp_pcb *pcb, const struct tcp_in_ctx *ctx);

static int tcp_input_delayed_close(struct tcp_pcb *pcb);

static void tcp_add_sack(struct tcp_pcb *pcb, u32_t left, u32_t right);
static void tcp_remove_sacks_lt(struct tcp_pcb *pcb, u32_t seq);

/* Drops off bytes from the front of chain p.  p stays its head, empty if
   need be: the TCP header in it is still read. */
static void tcp_chain_adj(struct rte_mbuf *p, u32_t off)
{
	struct rte_mbuf *q = p;

	rte_pktmbuf_pkt_len(p) -= off;
	while (rte_pktmbuf_data_len(q) < off) {
		off -= rte_pktmbuf_data_len(q);
		rte_pktmbuf_data_len(q) = 0;
		q = q->next;
	}
	rte_pktmbuf_data_len(q) -= off;
	q->data_off += off;
}

/**
 * The initial input processing of TCP. It verifies the TCP header, demultiplexes
 * the segment between the PCBs and passes it on to tcp_process(), which implements
 * the TCP finite state machine. This function is called by the IP layer (in
 * ip_input()).
 *
 * @param p received TCP segment to process (its data starting at the TCP header)
 * @param inp network interface on which this segment was received
 */
void tcp_input(struct rte_mbuf *p, struct netif *inp, struct ip_data *ip_data_p)
{
	struct tcp_pcb *pcb;
	struct tcp_pcb *lpcb;
	struct tcp_pcb *lpcb_any = NULL;
	struct tcp_pcb *tw = NULL;
	tcp_err_fn tw_errf = NULL;
	void *tw_arg = NULL;
	struct tcp_in_ctx ctx;
	u8_t optbuf[40];
	u8_t hdrlen_bytes;
	enum dpip_rx_cksum rx;
	err_t err;

	DPIP_ASSERT("tcp_input: invalid mbuf", p != NULL);

	TCP_STATS_INC(tcp.recv);

	ctx.tcphdr = rte_pktmbuf_mtod(p, struct tcp_hdr *);

	/* Check that TCP header fits in payload */
	if (rte_pktmbuf_data_len(p) < TCP_HLEN) {
		/* drop short packets */
		DPIP_DEBUGF(TCP_INPUT_DEBUG,
			    ("tcp_input: short packet (%" U16_F
			     " bytes) discarded\n", rte_pktmbuf_pkt_len(p)));
		TCP_STATS_INC(tcp.lenerr);
		goto dropped;
	}

	/* Don't even process incoming broadcasts/multicasts. */
	if (ip_addr_isbroadcast
	    (ip_current_dest_addr(ip_data_p), ip_current_netif(ip_data_p))
	    || ip_addr_ismulticast(ip_current_dest_addr(ip_data_p))) {
		TCP_STATS_INC(tcp.proterr);
		goto dropped;
	}

	/* Verify the TCP checksum, unless the device has. */
	rx = dpip_rx_l4_cksum(p);
	if (rx == DPIP_RX_CKSUM_BAD ||
	    (rx == DPIP_RX_CKSUM_UNKNOWN &&
	     ip_chksum_pseudo(p, IP_PROTO_TCP, rte_pktmbuf_pkt_len(p),
			      ip_current_src_addr(ip_data_p),
			      ip_current_dest_addr(ip_data_p)) != 0)) {
		DPIP_DEBUGF(TCP_INPUT_DEBUG,
			    ("tcp_input: packet discarded due to failing checksum\n"));
		TCP_STATS_INC(tcp.chkerr);
		goto dropped;
	}

	/* sanity-check header length */
	hdrlen_bytes = TCPH_HDRLEN_BYTES(ctx.tcphdr);
	if ((hdrlen_bytes < TCP_HLEN)
	    || (hdrlen_bytes > rte_pktmbuf_pkt_len(p))) {
		DPIP_DEBUGF(TCP_INPUT_DEBUG,
			    ("tcp_input: invalid header length (%" U16_F ")\n",
			     (u16_t) hdrlen_bytes));
		TCP_STATS_INC(tcp.lenerr);
		goto dropped;
	}

	/* the options, which may span mbufs; then p is the data */
	tcp_parseopt(&ctx, rte_pktmbuf_read(p, TCP_HLEN, hdrlen_bytes - TCP_HLEN, optbuf),
		     hdrlen_bytes - TCP_HLEN);
	tcp_chain_adj(p, hdrlen_bytes);

	/* Convert fields in TCP header to host byte order. */
	ctx.tcphdr->src_port = rte_be_to_cpu_16(ctx.tcphdr->src_port);
	ctx.tcphdr->dst_port = rte_be_to_cpu_16(ctx.tcphdr->dst_port);
	ctx.seqno = ctx.tcphdr->sent_seq = rte_be_to_cpu_32(ctx.tcphdr->sent_seq);
	ctx.ackno = ctx.tcphdr->recv_ack = rte_be_to_cpu_32(ctx.tcphdr->recv_ack);
	ctx.tcphdr->rx_win = rte_be_to_cpu_16(ctx.tcphdr->rx_win);

	ctx.flags = TCPH_FLAGS(ctx.tcphdr);
	ctx.tcplen = rte_pktmbuf_pkt_len(p);
	if (ctx.flags & (TCP_FIN | TCP_SYN)) {
		ctx.tcplen++;
		if (ctx.tcplen < rte_pktmbuf_pkt_len(p)) {
			/* u16_t overflow, cannot handle this */
			DPIP_DEBUGF(TCP_INPUT_DEBUG,
				    ("tcp_input: length u16_t overflow, cannot handle this\n"));
			TCP_STATS_INC(tcp.lenerr);
			goto dropped;
		}
	}

	/* Demultiplex an incoming segment: an active connection first, then
	   TIME-WAIT, then the listeners.  A segment for a 4-tuple a pcb holds
	   on another netif is dropped: the tables hold one pcb per 4-tuple. */
	pcb = tcp_pcb_lookup(&tcp_active_pcbs, ip_current_dest_addr(ip_data_p),
			     ctx.tcphdr->dst_port, ip_current_src_addr(ip_data_p),
			     ctx.tcphdr->src_port);
	if (pcb != NULL && pcb->netif_idx != NETIF_NO_INDEX &&
	    pcb->netif_idx != netif_get_index(inp))
		goto dropped;
	if (pcb != NULL) {
		DPIP_ASSERT("tcp_input: active pcb->state != CLOSED",
			    pcb->state != CLOSED);
		DPIP_ASSERT("tcp_input: active pcb->state != TIME-WAIT",
			    pcb->state != TIME_WAIT);
		DPIP_ASSERT("tcp_input: active pcb->state != LISTEN",
			    pcb->state != LISTEN);
	}

	if (pcb == NULL) {
		pcb = tcp_pcb_lookup(&tcp_tw_pcbs, ip_current_dest_addr(ip_data_p),
				     ctx.tcphdr->dst_port, ip_current_src_addr(ip_data_p),
				     ctx.tcphdr->src_port);
		ctx.reopen = 0;
		if (pcb != NULL && pcb->netif_idx != NETIF_NO_INDEX &&
		    pcb->netif_idx != netif_get_index(inp))
			goto dropped;
		if (pcb != NULL) {
			DPIP_ASSERT("tcp_input: TIME-WAIT pcb->state == TIME-WAIT",
				    pcb->state == TIME_WAIT);
			DPIP_DEBUGF(TCP_INPUT_DEBUG,
				    ("tcp_input: packet for a TIME-WAIT connection.\n"));
			if (!tcp_timewait_reopen(pcb, &ctx)) {
				tcp_timewait_input(pcb, ip_data_p, &ctx);
				rte_pktmbuf_free(p);
				return;
			}
			tw = pcb;
		}
		pcb = NULL;

		/* Finally, if we still did not get a match, we check all PCBs that
		   are LISTENing for incoming connections. */

		TAILQ_FOREACH(lpcb, &tcp_listen_pcbs, next) {
			if ((lpcb->netif_idx != NETIF_NO_INDEX &&
			     lpcb->netif_idx != netif_get_index(inp)) ||
			    lpcb->local_port != ctx.tcphdr->dst_port ||
			    !IP_ADDR_PCB_VERSION_MATCH(lpcb, ip_current_dest_addr(ip_data_p)))
				continue;
			if (ip_addr_eq(&lpcb->local_ip, ip_current_dest_addr(ip_data_p)))
				break;	/* an exact match wins */
			if (IP_IS_ANY_TYPE_VAL(lpcb->local_ip) || ip_addr_isany(&lpcb->local_ip))
				lpcb_any = lpcb;
		}
		if (lpcb == NULL)
			lpcb = lpcb_any;

		if (tw != NULL) {
			if (lpcb == NULL) {	/* no new incarnation: TIME-WAIT stays */
				tcp_timewait_input(tw, ip_data_p, &ctx);
				rte_pktmbuf_free(p);
				return;
			}
			/* a new incarnation: the old one goes, the SYN to the
			   listener, numbered above anything the old one sent */
			ctx.reopen = 1;
			ctx.reopen_iss = tw->snd_nxt + 65535 + 2;
			if (!(tw->flags & TF_RXCLOSED)) {
				tw_errf = tw->errf;
				tw_arg = tw->callback_arg;
			}
			tcp_pcb_remove(&tcp_tw_pcbs, tw);
			tcp_free(tw);
		}

		if (lpcb != NULL) {
			tcp_listen_input(lpcb, inp, ip_data_p, &ctx);
			rte_pktmbuf_free(p);
			/* the old incarnation was still the application's (as
			   tcp_abandon()); last, it may close the listener */
			TCP_EVENT_ERR(tw_errf, tw_arg, ERR_CLSD);
			return;
		}
	}

	if (pcb != NULL) {
		/* The incoming segment belongs to a connection. */
#if TCP_INPUT_DEBUG
		tcp_debug_print_state(pcb->state);
#endif /* TCP_INPUT_DEBUG */

		/* Set up a tcp_seg structure. */
		ctx.inseg.next = NULL;
		ctx.inseg.len = rte_pktmbuf_pkt_len(p);
		ctx.inseg.p = p;
		ctx.inseg.tcphdr = ctx.tcphdr;

		ctx.recv_data = NULL;
		ctx.recv_acked = 0;
		ctx.rtt_xmit_us = ctx.sack_xmit_us = 0;
		ctx.rexmit_acked = 0;
		ctx.dsack = 0;
		ctx.acked = ctx.delivered = 0;
		ctx.was_syn = 0;

		pcb->recv_flags = TF_INPUT;
		err = tcp_process(pcb, ip_data_p, &ctx);
		/* A return value of ERR_ABRT means that tcp_abort() was called
		   and that the pcb has been freed. If so, we don't do anything. */
		if (err != ERR_ABRT) {
			if (pcb->recv_flags & TF_RESET) {
				/* TF_RESET means that the connection was reset by the other
				   end. We then call the error callback to inform the
				   application that the connection is dead before we
				   deallocate the PCB. */
				TCP_EVENT_ERR(pcb->errf, pcb->callback_arg,
					      ERR_RST);
				tcp_pcb_remove(&tcp_active_pcbs, pcb);
				tcp_free(pcb);
			} else {
				err = ERR_OK;
				/* The FIN was charged to the window, and no tcp_recved()
				   gives it back.  Before the callbacks: a tcp_close() from
				   one would take it for unread data and reset. */
				if ((pcb->recv_flags & TF_GOT_FIN) &&
				    pcb->rcv_wnd != TCP_WND_MAX(pcb))
					pcb->rcv_wnd++;
				/* If the application has registered a "sent" function to be
				   called when new send buffer space is available, we call it
				   now. */
				if (ctx.recv_acked > 0) {
					TCP_EVENT_SENT(pcb, ctx.recv_acked, err);
					if (err == ERR_ABRT) {
						goto aborted;
					}
					ctx.recv_acked = 0;
				}

				if (tcp_input_delayed_close(pcb)) {
					goto aborted;
				}

				if (ctx.recv_data != NULL) {
					if (pcb->flags & TF_RXCLOSED) {
						/* received data although already closed -> abort (send RST) to
						   notify the remote host that not all data has been processed */
						tcp_abort(pcb);
						goto aborted;
					}

					/* Notify application that data has been received. */
					pcb->stats.received += rte_pktmbuf_pkt_len(ctx.recv_data);
					TCP_EVENT_RECV(pcb, ctx.recv_data,
						       ERR_OK, err);
					ctx.recv_data = NULL;	/* the callback owns it now */
					if (err == ERR_ABRT) {
						goto aborted;
					}
					/* closed from the callback: no more of them */
					if (tcp_input_delayed_close(pcb)) {
						goto aborted;
					}
				}

				/* If a FIN segment was received, we call the callback
				   function with a NULL buffer to indicate EOF. */
				if (pcb->recv_flags & TF_GOT_FIN) {
					TCP_EVENT_CLOSED(pcb, err);
					if (err == ERR_ABRT) {
						goto aborted;
					}
				}

				if (tcp_input_delayed_close(pcb)) {
					goto aborted;
				}
				/* Try to send something out. */
				tcp_output(pcb);
				/* input is over: a later tcp_close() must not
				   leave the freeing to it */
				pcb->recv_flags = 0;
			}
		}
		/* Jump target if pcb has been aborted in a callback (by calling tcp_abort()).
		   Below this line, 'pcb' may not be dereferenced! */
 aborted:
		rte_pktmbuf_free(ctx.recv_data);	/* never handed to the app */

		/* give up our reference to inseg.p */
		if (ctx.inseg.p != NULL) {
			rte_pktmbuf_free(ctx.inseg.p);
			ctx.inseg.p = NULL;
		}
	} else {
		/* If no matching PCB was found, send a TCP RST (reset) to the
		   sender. */
		DPIP_DEBUGF(TCP_RST_DEBUG,
			    ("tcp_input: no PCB match found, resetting.\n"));
		if (!(TCPH_FLAGS(ctx.tcphdr) & TCP_RST)) {
			TCP_STATS_INC(tcp.proterr);
			TCP_STATS_INC(tcp.drop);
			tcp_rst_netif(inp, ctx.ackno, ctx.seqno + ctx.tcplen,
				      ip_current_dest_addr(ip_data_p),
				      ip_current_src_addr(ip_data_p),
				      ctx.tcphdr->dst_port, ctx.tcphdr->src_port, ctx.flags);
		}
		rte_pktmbuf_free(p);
	}

	return;
 dropped:
	TCP_STATS_INC(tcp.drop);
	rte_pktmbuf_free(p);
}

/* pcb->ooseq_mbufs counts the mbufs of pcb->ooseq as segments join it,
   leave it or are cut there, for tcp_ooseq_room() not to walk it. */
static void tcp_ooseq_check(const struct tcp_pcb *pcb)
{
#ifdef DPIP_DEBUG_INVARIANTS
	const struct tcp_seg *seg;
	unsigned held = 0;

	for (seg = pcb->ooseq; seg != NULL; seg = seg->next)
		held += seg->p->nb_segs;
	DPIP_ASSERT("tcp_ooseq_check: ooseq_mbufs", held == pcb->ooseq_mbufs);
#else
	DPIP_UNUSED_ARG(pcb);
#endif
}

/* Whether out-of-order data p may be queued.  It is held in whole mbufs
   (one-byte segments would take one each, up to the window): a pcb keeps
   at most TCP_OOSEQ_MAX_MBUFS of them, and none while p's pool runs short,
   so that reception goes on for everybody; the sender retransmits. */
static int tcp_ooseq_room(const struct tcp_pcb *pcb, const struct rte_mbuf *p)
{
	tcp_ooseq_check(pcb);
	if (pcb->ooseq_mbufs + p->nb_segs > TCP_OOSEQ_MAX_MBUFS)
		return 0;
	return !pbuf_pool_short(p);
}

/* Frees seg off pcb->ooseq; the one behind it. */
static struct tcp_seg *tcp_ooseq_free(struct tcp_pcb *pcb, struct tcp_seg *seg)
{
	struct tcp_seg *next = seg->next;

	pcb->ooseq_mbufs -= seg->p->nb_segs;
	tcp_seg_free(seg);
	return next;
}

/* Cuts seg, on pcb->ooseq, to len bytes: mbufs past them are freed. */
static void tcp_ooseq_cut(struct tcp_pcb *pcb, struct tcp_seg *seg, u16_t len)
{
	pcb->ooseq_mbufs -= seg->p->nb_segs;
	seg->len = len;
	pbuf_realloc(seg->p, len);
	pcb->ooseq_mbufs += seg->p->nb_segs;
}

/* RFC 5827 early retransmit: with fewer than four segments outstanding
   and nothing new to send, three duplicate ACKs may never come; one fewer
   than the segments outstanding will do. */
static int tcp_early_rexmit(const struct tcp_pcb *pcb)
{
	const struct tcp_seg *seg;
	unsigned n = 0;

	if (pcb->unsent != NULL)
		return 0;
	for (seg = pcb->unacked; seg != NULL && n < 4; seg = seg->next)
		n++;
	return n >= 2 && n < 4 && pcb->dupacks >= n - 1;
}

/* RFC 2018 / 6675 scoreboard: mark the unacked segments this ACK's SACK
   blocks cover.  A block at or below the cumulative ACK (a D-SACK, RFC
   2883) or beyond what was sent says nothing about holes. */
static void tcp_sack_mark(struct tcp_pcb *pcb, struct tcp_in_ctx *ctx)
{
	struct {
		u32_t left, right;
	} b[RTE_DIM(ctx->sacks)];
	struct tcp_seg *seg;
	u32_t high = ctx->ackno;
	u8_t i, n = 0;

	if (!(pcb->flags & TF_SACK))
		return;
	for (i = 0; i < ctx->nsacks; i++) {
		u32_t right = ctx->sacks[i].right;

		if (!TCP_SEQ_GT(right, ctx->ackno)) {
			/* a D-SACK is the first block (RFC 2883 4); a stale one
			   below the cumulative ACK elsewhere says nothing */
			if (i == 0) {
				ctx->dsack = 1;
				ctx->dsack_right = right;
			}
			continue;
		}
		if (TCP_SEQ_GT(right, pcb->snd_nxt))
			continue;
		b[n].left = ctx->sacks[i].left;
		b[n++].right = right;
		if (TCP_SEQ_GT(right, high))
			high = right;
	}
	/* in sequence order, not the blocks' (most recent first): RACK would
	   take a lower block marked after a higher one for reordering */
	for (seg = pcb->unacked; seg != NULL; seg = seg->next) {
		u32_t seq;

		if (seg->flags & TF_SEG_SACKED)
			continue;
		seq = rte_be_to_cpu_32(seg->tcphdr->sent_seq);
		if (!TCP_SEQ_LT(seq, high))
			break;
		for (i = 0; i < n; i++)
			if (TCP_SEQ_GEQ(seq, b[i].left) &&
			    TCP_SEQ_LEQ(seq + TCP_TCPLEN(seg), b[i].right))
				break;
		if (i == n)
			continue;
		tcp_seg_sack(pcb, seg);
		if (!(seg->flags & TF_SEG_REXMIT))
			ctx->sack_xmit_us = RTE_MAX(ctx->sack_xmit_us, seg->xmit_us);
		tcp_seg_delivered(pcb, ctx, seg);
	}
}

/** Called from tcp_input to check for TF_CLOSED flag. This results in closing
 * and deallocating a pcb at the correct place to ensure no one references it
 * any more.
 * @returns 1 if the pcb has been closed and deallocated, 0 otherwise
 */
static int tcp_input_delayed_close(struct tcp_pcb *pcb)
{
	DPIP_ASSERT("tcp_input_delayed_close: invalid pcb", pcb != NULL);

	if (pcb->recv_flags & TF_CLOSED) {
		/* The connection has been closed and we will deallocate the
		   PCB. */
		if (!(pcb->flags & TF_RXCLOSED)) {
			/* Connection closed although the application has only shut down the
			   tx side: call the PCB's err callback and indicate the closure to
			   ensure the application doesn't continue using the PCB. */
			TCP_EVENT_ERR(pcb->errf, pcb->callback_arg, ERR_CLSD);
		}
		tcp_pcb_remove(&tcp_active_pcbs, pcb);
		tcp_free(pcb);
		return 1;
	}
	return 0;
}

/**
 * Called by tcp_input() when a segment arrives for a listening
 * connection (from tcp_input()).
 *
 * @param pcb the tcp_pcb (listen) for which a segment arrived
 *
 */
/* Whether lpcb still listens. */
static int tcp_listening(const struct tcp_pcb *lpcb)
{
	const struct tcp_pcb *pcb;

	TAILQ_FOREACH(pcb, &tcp_listen_pcbs, next)
		if (pcb == lpcb)
			return 1;
	return 0;
}

static void
tcp_listen_input(struct tcp_pcb *pcb, struct netif *inp,
		 struct ip_data *ip_data_p, struct tcp_in_ctx *ctx)
{
	struct tcp_pcb *npcb;
	unsigned removals;
	u32_t iss;
	err_t rc;

	if (ctx->flags & TCP_RST) {
		/* An incoming RST should be ignored. Return. */
		return;
	}

	DPIP_ASSERT("tcp_listen_input: invalid pcb", pcb != NULL);

	/* In the LISTEN state, we check for incoming SYN segments,
	   creates a new PCB, and responds with a SYN|ACK. */
	if (ctx->flags & TCP_ACK) {
		/* For incoming segments with the ACK flag set, respond with a
		   RST. */
		DPIP_DEBUGF(TCP_RST_DEBUG,
			    ("tcp_listen_input: ACK in LISTEN, sending reset\n"));
		tcp_rst_netif(inp, ctx->ackno, ctx->seqno + ctx->tcplen,
			      ip_current_dest_addr(ip_data_p),
			      ip_current_src_addr(ip_data_p), ctx->tcphdr->dst_port,
			      ctx->tcphdr->src_port, ctx->flags);
	} else if (ctx->flags & TCP_SYN) {
		DPIP_DEBUGF(TCP_DEBUG,
			    ("TCP connection request %" U16_F " -> %" U16_F
			     ".\n", ctx->tcphdr->src_port, ctx->tcphdr->dst_port));
		/* half-open connections never crowd out the rest */
		removals = tcp_pcb_removals;
		if (tcp_half_open >= TCP_SYN_RCVD_MAX)
			tcp_recycle_half_open(NULL);
		npcb = tcp_new();
		/* Either may have recycled a connection, and its err callback
		   closed this listener. */
		if (tcp_pcb_removals != removals && !tcp_listening(pcb)) {
			if (npcb != NULL)
				tcp_abandon(npcb, 0);
			return;
		}
		/* If a new PCB could not be created (probably due to lack of memory),
		   we don't do anything, but rely on the sender will retransmit the
		   SYN at a time when we have more memory available. */
		if (npcb == NULL) {
			err_t err;
			DPIP_DEBUGF(TCP_DEBUG,
				    ("tcp_listen_input: connection request refused, out of pcbs\n"));
			TCP_STATS_INC(tcp.memerr);
			if (pcb->accept != NULL) {
				err = pcb->accept(pcb->callback_arg, NULL, ERR_MEM);
				DPIP_UNUSED_ARG(err);	/* nothing to undo */
			}
			return;
		}
		/* Set up the new PCB. */
		ip_addr_copy(npcb->local_ip, *ip_current_dest_addr(ip_data_p));
		ip_addr_copy(npcb->remote_ip, *ip_current_src_addr(ip_data_p));
		npcb->local_port = pcb->local_port;
		npcb->remote_port = ctx->tcphdr->src_port;
		npcb->mss = tcp_initial_mss(&npcb->remote_ip);
		npcb->state = SYN_RCVD;
		npcb->rcv_nxt = ctx->seqno + 1;
		npcb->rcv_ann_right_edge = npcb->rcv_nxt;
		iss = ctx->reopen ? ctx->reopen_iss : tcp_next_iss(npcb);
		npcb->snd_wl2 = iss;
		npcb->snd_nxt = iss;
		npcb->lastack = iss;
		npcb->rack_end_seq = npcb->rack_fack = iss;
		npcb->snd_lbb = iss;
		npcb->snd_wl1 = ctx->seqno - 1;	/* initialise to seqno-1 to force window update */
		npcb->listener = pcb;
		/* inherit socket options, keepalive timing and Nagle */
		npcb->so_options = pcb->so_options & SOF_INHERITED;
		npcb->keep_idle = pcb->keep_idle;
		npcb->keep_intvl = pcb->keep_intvl;
		npcb->keep_cnt = pcb->keep_cnt;
		tcp_cc_init(npcb, pcb->cc);
		npcb->pacing = pcb->pacing;
		npcb->max_pacing_rate = pcb->max_pacing_rate;
		if (tcp_nagle_disabled(pcb))
			tcp_nagle_disable(npcb);
		npcb->netif_idx = pcb->netif_idx;
		/* Register the new PCB so that we can begin receiving segments
		   for it. */
		TCP_REG_ACTIVE(npcb);

		tcp_applyopt(npcb, ctx);
		npcb->snd_wnd = ctx->tcphdr->rx_win;
		npcb->snd_wnd_max = npcb->snd_wnd;

		npcb->mss =
		    tcp_eff_send_mss(npcb->mss, &npcb->local_ip,
				     &npcb->remote_ip);


		/* Send a SYN|ACK together with the MSS option. */
		rc = tcp_enqueue_flags(npcb, TCP_SYN | TCP_ACK);
		if (rc == ERR_MEM && tcp_recycle_half_open(npcb)) {
			/* the pcb fitted, the segment did not: same remedy as
			   tcp_new, and the same caveat; npcb went with the
			   listener */
			if (!tcp_listening(pcb))
				return;
			rc = tcp_enqueue_flags(npcb, TCP_SYN | TCP_ACK);
		}
		if (rc != ERR_OK) {
			DPIP_DEBUGF(TCP_DEBUG,
				    ("tcp_listen_input: connection request refused, no memory for SYN|ACK\n"));
			tcp_abandon(npcb, 0);
			return;
		}
		tcp_output(npcb);
	}
	return;
}

/* RFC 1122 4.2.2.13, RFC 6191: a SYN may reopen a connection still in
   TIME-WAIT if it is no old duplicate -- its sequence number past the old
   connection's, or its timestamp newer.  A peer reusing its port within
   our 2 MSL otherwise gets the old connection's ACK, resets it, and tries
   again until its connect() times out (as one test did). */
static int tcp_timewait_reopen(const struct tcp_pcb *pcb, const struct tcp_in_ctx *ctx)
{
	if ((ctx->flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN)) != TCP_SYN)
		return 0;
	if (TCP_SEQ_GT(ctx->seqno, pcb->rcv_nxt))
		return 1;
	return (pcb->flags & TF_TIMESTAMP) && ctx->has_ts &&
	       (s32_t)(ctx->tsval - pcb->ts_recent) > 0;
}

/**
 * Called by tcp_input() when a segment arrives for a connection in
 * TIME_WAIT.
 *
 * @param pcb the tcp_pcb for which a segment arrived
 *
 */
static void
tcp_timewait_input(struct tcp_pcb *pcb, struct ip_data *ip_data_p,
		   struct tcp_in_ctx *ctx)
{
	/* RFC 1337: in TIME_WAIT, ignore RST and ACK FINs + any 'acceptable' segments */
	/* RFC 793 3.9 Event Processing - Segment Arrives:
	 * - first check sequence number - we skip that one in TIME_WAIT (always
	 *   acceptable since we only send ACKs)
	 * - second check the RST bit (... return) */
	if (ctx->flags & TCP_RST) {
		return;
	}

	DPIP_ASSERT("tcp_timewait_input: invalid pcb", pcb != NULL);

	/* - fourth, check the SYN bit, */
	if (ctx->flags & TCP_SYN) {
		/* If an incoming segment is not acceptable, an acknowledgment
		   should be sent in reply */
		if (TCP_SEQ_BETWEEN
		    (ctx->seqno, pcb->rcv_nxt, pcb->rcv_nxt + pcb->rcv_wnd)) {
			/* If the SYN is in the window it is an error, send a reset */
			tcp_rst(pcb, ctx->ackno, ctx->seqno + ctx->tcplen,
				ip_current_dest_addr(ip_data_p),
				ip_current_src_addr(ip_data_p),
				ctx->tcphdr->dst_port, ctx->tcphdr->src_port, ctx->flags);
			return;
		}
	} else if (ctx->flags & TCP_FIN) {
		/* - eighth, check the FIN bit: Remain in the TIME-WAIT state.
		   Restart the 2 MSL time-wait timeout. */
		pcb->tmr = tcp_ticks;
	}

	if ((ctx->tcplen > 0)) {
		/* Acknowledge data, FIN or out-of-window SYN */
		tcp_ack_now(pcb);
		tcp_output(pcb);
	}
	return;
}

static void tcp_timewait_enter(struct tcp_pcb *pcb)
{
	DPIP_DEBUGF(TCP_DEBUG,
		    ("TCP connection closed: %s %" U16_F " -> %" U16_F ".\n",
		     tcp_debug_state_str(pcb->state), pcb->remote_port,
		     pcb->local_port));
	tcp_pcb_purge(pcb);
	TCP_RMV_ACTIVE(pcb);
	pcb->state = TIME_WAIT;
	pcb->tmr = tcp_ticks;	/* 2 MSL from here: closed, input stopped refreshing it */
	TCP_REG(&tcp_tw_pcbs, pcb);
}

/**
 * Implements the TCP state machine. Called by tcp_input. In some
 * states tcp_receive() is called to receive data.
 *
 * @param pcb the tcp_pcb for which a segment arrived
 * @param ctx the segment, set up by tcp_input()
 */
static err_t
tcp_process(struct tcp_pcb *pcb, struct ip_data *ip_data_p,
	    struct tcp_in_ctx *ctx)
{
	struct tcp_seg *rseg;
	err_t err;

	err = ERR_OK;

	DPIP_ASSERT("tcp_process: invalid pcb", pcb != NULL);

	/* Process incoming RST segments. */
	if (ctx->flags & TCP_RST) {
		/* "In the SYN-SENT state (a RST received in response to an initial SYN),
		   the RST is acceptable if the ACK bit is set and the ACK field
		   acknowledges the SYN."
		   "In all states except SYN-SENT, all reset (RST) segments are validated
		   by checking their SEQ-fields." */
		if (pcb->state == SYN_SENT ?
		    (ctx->flags & TCP_ACK) && ctx->ackno == pcb->snd_nxt :
		    ctx->seqno == pcb->rcv_nxt) {
			DPIP_DEBUGF(TCP_INPUT_DEBUG,
				    ("tcp_process: Connection RESET\n"));
			DPIP_ASSERT("tcp_input: pcb->state != CLOSED",
				    pcb->state != CLOSED);
			pcb->recv_flags |= TF_RESET;
			tcp_clear_flags(pcb, TF_ACK_DELAY);
			return ERR_RST;
		}
		/* If the sequence number is inside the window, we send a challenge ACK
		   and wait for a re-send with matching sequence number.
		   This follows RFC 5961 section 3.2 and addresses CVE-2004-0230
		   (RST spoofing attack), which is present in RFC 793 RST handling. */
		if (pcb->state != SYN_SENT &&
		    TCP_SEQ_BETWEEN(ctx->seqno, pcb->rcv_nxt,
				    pcb->rcv_nxt + pcb->rcv_wnd))
			tcp_ack_now(pcb);
		DPIP_DEBUGF(TCP_INPUT_DEBUG,
			    ("tcp_process: unacceptable reset seqno %"
			     U32_F " rcv_nxt %" U32_F "\n", ctx->seqno,
			     pcb->rcv_nxt));
		return ERR_OK;
	}

	if ((ctx->flags & TCP_SYN)
	    && (pcb->state != SYN_SENT && pcb->state != SYN_RCVD)) {
		/* Cope with new connection attempt after remote end crashed */
		tcp_ack_now(pcb);
		return ERR_OK;
	}

	/* RFC 9293 3.10.7.4: a segment outside the window, or acking what was
	   never sent, only draws an ACK.  Both edges are inclusive, as Linux's
	   tcp_sequence(): the ACK on data into a zero window still counts. */
	if (pcb->state != SYN_SENT && !(ctx->flags & TCP_SYN)) {
		if (!(ctx->flags & TCP_ACK))
			return ERR_OK;
		if (TCP_SEQ_LT(ctx->seqno + ctx->tcplen, pcb->rcv_nxt) ||
		    TCP_SEQ_GT(ctx->seqno, pcb->rcv_nxt + pcb->rcv_wnd) ||
		    (pcb->state > SYN_RCVD && TCP_SEQ_GT(ctx->ackno, pcb->snd_nxt))) {
			tcp_ack_now(pcb);
			return ERR_OK;
		}
	}

	/* once closed, the closing states' timeouts count from the close or the
	   last MSS acked (tcp_receive), not from any segment */
	if (!(pcb->flags & TF_RXCLOSED) || pcb->state == ESTABLISHED ||
	    pcb->state == CLOSE_WAIT)
		pcb->tmr = tcp_ticks;
	pcb->keep_cnt_sent = 0;
	pcb->persist_probe = 0;

	/* SYN-SENT: only once the SYN|ACK is acceptable (RFC 9293 3.10.7.3).
	   SYN-RECEIVED: the SYN that made the pcb negotiated, and our SYN|ACK
	   answered it; another one, resent or not, changes nothing. */
	if (pcb->state != SYN_SENT &&
	    !(pcb->state == SYN_RCVD && (ctx->flags & TCP_SYN)))
		tcp_applyopt(pcb, ctx);

	/* Do different things depending on the TCP state. */
	switch (pcb->state) {
	case SYN_SENT:
		DPIP_DEBUGF(TCP_INPUT_DEBUG,
			    ("SYN-SENT: ctx->ackno %" U32_F " pcb->snd_nxt %"
			     U32_F " unacked %s %" U32_F "\n", ctx->ackno,
			     pcb->snd_nxt, pcb->unacked ? "" : " empty:",
			     pcb->unacked ? rte_be_to_cpu_32(pcb->unacked->tcphdr->
						       sent_seq) : 0));
		/* received SYN ACK with expected sequence number? */
		if ((ctx->flags & TCP_ACK) && (ctx->flags & TCP_SYN)
		    && (ctx->ackno == pcb->lastack + 1)) {
			tcp_applyopt(pcb, ctx);
			pcb->rcv_nxt = ctx->seqno + 1;
			pcb->rcv_ann_right_edge = pcb->rcv_nxt;
			pcb->lastack = ctx->ackno;
			pcb->snd_wnd = ctx->tcphdr->rx_win;
			pcb->snd_wnd_max = pcb->snd_wnd;
			pcb->snd_wl1 = ctx->seqno - 1;	/* initialise to seqno - 1 to force window update */
			pcb->state = ESTABLISHED;
			tcp_clear_flags(pcb, TF_RTO);	/* a resent SYN's episode ends with its SYN|ACK */
			/* more than one resent SYN: one segment (RFC 6928 2, as Linux) */
			pcb->cwnd = pcb->nrtx > 1 ? pcb->mss : DPIP_TCP_CALC_INITIAL_CWND(pcb->mss);
			/* as tcp_receive() for an ACK of new data */
			pcb->nrtx = 0;
			pcb->rto = tcp_rto_ticks(pcb);	/* the SYN's backoff is not the data's (RFC 6298 5.7) */
			DPIP_DEBUGF(TCP_CWND_DEBUG,
				    ("tcp_process (SENT): cwnd %" TCPWNDSIZE_F
				     " ssthresh %" TCPWNDSIZE_F "\n", pcb->cwnd,
				     pcb->ssthresh));
			DPIP_ASSERT("pcb->snd_queuelen > 0",
				    (pcb->snd_queuelen > 0));
			--pcb->snd_queuelen;
			DPIP_DEBUGF(TCP_QLEN_DEBUG,
				    ("tcp_process: SYN-SENT --queuelen %"
				     TCPWNDSIZE_F "\n",
				     (tcpwnd_size_t) pcb->snd_queuelen));
			rseg = pcb->unacked;
			if (rseg == NULL) {
				/* might happen if tcp_output fails in tcp_rexmit_rto()
				   in which case the segment is on the unsent list */
				rseg = pcb->unsent;
				DPIP_ASSERT("no segment to free", rseg != NULL);
				pcb->unsent = rseg->next;
				tcp_unsent_out(pcb, rseg);
			} else {
				pcb->unacked = rseg->next;
				tcp_unacked_out(pcb, rseg);
			}
			/* The SYN's round trip is the first RTT sample, unless
			   it was resent (Karn): the first flight's RTO and
			   probe timeout are the path's, not the default's. */
			if (rseg->xmit_us != 0 && !(rseg->flags & TF_SEG_REXMIT))
				tcp_rtt_sample(pcb, (u32_t)RTE_MIN(sys_now_us() - rseg->xmit_us,
								   (uint64_t)UINT32_MAX));
			tcp_seg_free(rseg);
			pcb->rtime = -1;

			/* Call the user specified function to call when successfully
			 * connected. */
			TCP_EVENT_CONNECTED(pcb, ERR_OK, err);
			if (err == ERR_ABRT) {
				return ERR_ABRT;
			}
			tcp_ack_now(pcb);
		}
		/* a SYN without ACK: the peer is opening to us at the same time
		   (RFC 9293 3.10.7.3, MUST-10); answer it with SYN|ACK */
		else if ((ctx->flags & TCP_SYN) && !(ctx->flags & TCP_ACK)) {
			struct tcp_seg *syn = pcb->unacked != NULL ? pcb->unacked : pcb->unsent;

			pcb->rcv_nxt = ctx->seqno + 1;
			pcb->rcv_ann_right_edge = pcb->rcv_nxt;
			tcp_applyopt(pcb, ctx);
			pcb->snd_wnd = ctx->tcphdr->rx_win;
			pcb->snd_wnd_max = pcb->snd_wnd;
			pcb->snd_wl1 = ctx->seqno - 1;	/* as above */
			pcb->state = SYN_RCVD;
			tcp_half_open_add(pcb);
			if (syn != NULL)
				TCPH_SET_FLAG(syn->tcphdr, TCP_ACK);
			pcb->rtime = 0;
			tcp_rexmit_rto(pcb);	/* our SYN again, now SYN|ACK */
		}
		/* received ACK? possibly a half-open connection */
		else if (ctx->flags & TCP_ACK) {
			/* send a RST to bring the other side in a non-synchronized state. */
			tcp_rst(pcb, ctx->ackno, ctx->seqno + ctx->tcplen,
				ip_current_dest_addr(ip_data_p),
				ip_current_src_addr(ip_data_p),
				ctx->tcphdr->dst_port, ctx->tcphdr->src_port, ctx->flags);
			/* The RST may just have ended an old connection the peer
			   held: the SYN again at once, not an RTO later.  Once per
			   timeout and not as one: anybody can send such ACKs, and
			   each spent one of the SYN's retries. */
			tcp_rexmit_partial(pcb);
		}
		break;
	case SYN_RCVD:
		if ((ctx->flags & TCP_SYN) && !(ctx->flags & TCP_ACK)) {
			if (ctx->seqno == pcb->rcv_nxt - 1) {
				/* Another copy of the SYN: our SYN|ACK again, once
				   per timeout and none of its retries spent (as
				   the SYN in SYN-SENT) */
				tcp_rexmit_partial(pcb);
			}
		} else {
			/* expected ACK number? */
			DPIP_DEBUGF(TCP_DEBUG,
				    ("SYN_RCVD: pcb=%p, in-ack=%u, last-ack+1=%u, snd_nxt=%u\n",
				     pcb, ctx->ackno, pcb->lastack + 1,
				     pcb->snd_nxt));
			if (TCP_SEQ_BETWEEN
			    (ctx->ackno, pcb->lastack + 1, pcb->snd_nxt)) {
				tcp_half_open_del(pcb);
				pcb->state = ESTABLISHED;
				tcp_clear_flags(pcb, TF_RTO);	/* a resent SYN|ACK's episode ends with its ACK */
				/* nor is its backoff the data's (RFC 6298 5.7): its
				   ACK brings no RTT sample to undo it */
				pcb->rto = tcp_rto_ticks(pcb);
				/* The window, before the callback and tcp_receive()
				   use it: the callback may send, and the algorithm
				   makes its first pacing rate of the window on this
				   very ACK (of the one byte the SYN|ACK went under,
				   a rate of bytes per second).  More than one resent
				   SYN|ACK (nrtx, which tcp_receive() zeroes): one
				   segment (RFC 6928 2, as Linux). */
				pcb->cwnd = pcb->nrtx > 1 ? pcb->mss :
				    DPIP_TCP_CALC_INITIAL_CWND(pcb->mss);
				/* that byte was full, this is not: no growth on
				   the SYN's sequence number */
				pcb->cwnd_limited = 0;
				DPIP_DEBUGF(TCP_CWND_DEBUG,
					    ("tcp_process (SYN_RCVD): cwnd %"
					     TCPWNDSIZE_F " ssthresh %"
					     TCPWNDSIZE_F "\n", pcb->cwnd,
					     pcb->ssthresh));
				DPIP_DEBUGF(TCP_DEBUG,
					    ("TCP connection established %"
					     U16_F " -> %" U16_F ".\n",
					     ctx->inseg.tcphdr->src_port,
					     ctx->inseg.tcphdr->dst_port));
				if (pcb->listener == NULL) {
					/* ours was an active open that met the
					   peer's (simultaneous open) */
					TCP_EVENT_CONNECTED(pcb, ERR_OK, err);
				} else {
					struct tcp_pcb *lpcb = pcb->listener;

					/* the listener's function and argument as they
					   are now, not at the SYN; a NULL accept is
					   ERR_ARG: aborted below */
					pcb->listener = NULL;
					pcb->callback_arg = lpcb->callback_arg;
					TCP_EVENT_ACCEPT(lpcb, pcb, ERR_OK, err);
				}
				if (err != ERR_OK) {
					/* If the accept function returns with an error, we abort
					 * the connection. */
					/* Already aborted? */
					if (err != ERR_ABRT) {
						tcp_abort(pcb);
					}
					return ERR_ABRT;
				}
				/* the SYN sits at rcv_nxt - 1, old: trim it and
				   answer at once (RFC 9293 3.10.7.4) */
				if (ctx->flags & TCP_SYN) {
					TCPH_UNSET_FLAG(ctx->inseg.tcphdr, TCP_SYN);
					ctx->flags &= ~TCP_SYN;
					ctx->was_syn = 1;
					ctx->inseg.tcphdr->sent_seq = ++ctx->seqno;
					ctx->tcplen = TCP_TCPLEN(&ctx->inseg);
					tcp_ack_now(pcb);
				}
				/* If there was any data contained within this ACK,
				 * we'd better pass it on to the application as well. */
				tcp_receive(pcb, ip_data_p, ctx);

				if (pcb->recv_flags & TF_GOT_FIN) {
					tcp_ack_now(pcb);
					/* closed from the callback: our FIN is past this ACK */
					pcb->state = pcb->state == FIN_WAIT_1 ? CLOSING : CLOSE_WAIT;
				}
			} else {
				/* incorrect ACK number, send RST */
				tcp_rst(pcb, ctx->ackno,
					ctx->seqno + ctx->tcplen,
					ip_current_dest_addr(ip_data_p),
					ip_current_src_addr(ip_data_p),
					ctx->tcphdr->dst_port, ctx->tcphdr->src_port, ctx->flags);
			}
		}
		break;
	case CLOSE_WAIT:
		/* FALLTHROUGH */
	case ESTABLISHED:
		tcp_receive(pcb, ip_data_p, ctx);
		if (pcb->recv_flags & TF_GOT_FIN) {	/* passive close */
			tcp_ack_now(pcb);
			pcb->state = CLOSE_WAIT;
		}
		break;
	case FIN_WAIT_1:
	case FIN_WAIT_2:
		tcp_receive(pcb, ip_data_p, ctx);
		if (pcb->state == FIN_WAIT_1 && ctx->ackno == pcb->snd_nxt &&
		    pcb->unsent == NULL) {
			pcb->state = FIN_WAIT_2;
			pcb->tmr = tcp_ticks;
		}
		if (pcb->recv_flags & TF_GOT_FIN) {
			tcp_ack_now(pcb);
			if (pcb->state == FIN_WAIT_2)
				tcp_timewait_enter(pcb);
			else
				pcb->state = CLOSING;
		}
		break;
	case CLOSING:
	case LAST_ACK:
		tcp_receive(pcb, ip_data_p, ctx);
		if (ctx->ackno == pcb->snd_nxt && pcb->unsent == NULL) {
			if (pcb->state == CLOSING) {
				tcp_timewait_enter(pcb);
			} else {
				DPIP_DEBUGF(TCP_DEBUG,
					    ("TCP connection closed: LAST_ACK %" U16_F
					     " -> %" U16_F ".\n",
					     ctx->inseg.tcphdr->src_port,
					     ctx->inseg.tcphdr->dst_port));
				/* bugfix #21699: don't set pcb->state to CLOSED here or we risk leaking segments */
				pcb->recv_flags |= TF_CLOSED;
			}
		}
		break;
	default:
		break;
	}
	return ERR_OK;
}

/**
 * Insert segment into the list (segments covered with new one will be deleted)
 *
 * Called from tcp_receive(); cseg joins pcb->ooseq unless it is the
 * incoming segment itself, in sequence.
 */
static void
tcp_oos_insert_segment(struct tcp_pcb *pcb, struct tcp_seg *cseg,
		       struct tcp_seg *next, struct tcp_in_ctx *ctx)
{
	DPIP_ASSERT("tcp_oos_insert_segment: invalid cseg", cseg != NULL);

	if (TCPH_FLAGS(cseg->tcphdr) & TCP_FIN) {
		/* received segment overlaps all following segments */
		while (next != NULL)
			next = tcp_ooseq_free(pcb, next);
	} else {
		/* delete some following segments
		   oos queue may have segments with FIN flag */
		while (next &&
		       TCP_SEQ_GEQ((ctx->seqno + cseg->len),
				   (next->tcphdr->sent_seq + next->len))) {
			/* cseg with FIN already processed; next's FIN only where cseg ends */
			if ((TCPH_FLAGS(next->tcphdr) & TCP_FIN) &&
			    ctx->seqno + cseg->len ==
			    next->tcphdr->sent_seq + next->len) {
				TCPH_SET_FLAG(cseg->tcphdr, TCP_FIN);
			}
			next = tcp_ooseq_free(pcb, next);
		}
		if (next &&
		    TCP_SEQ_GT(ctx->seqno + cseg->len, next->tcphdr->sent_seq)) {
			/* We need to trim the incoming segment. */
			cseg->len = (u16_t) (next->tcphdr->sent_seq - ctx->seqno);
			pbuf_realloc(cseg->p, cseg->len);
		}
	}
	cseg->next = next;
	if (cseg != &ctx->inseg)
		pcb->ooseq_mbufs += cseg->p->nb_segs;
}

/** Remove segments from a list if the incoming ACK acknowledges them */
static struct tcp_seg *tcp_free_acked_segments(struct tcp_pcb *pcb,
					       struct tcp_seg *seg_list,
					       int from_unacked,
					       struct tcp_in_ctx *ctx)
{
	struct tcp_seg *next;
	u16_t clen;

	while (seg_list != NULL &&
	       TCP_SEQ_LEQ(rte_be_to_cpu_32(seg_list->tcphdr->sent_seq) +
			   TCP_TCPLEN(seg_list), ctx->ackno)) {
		DPIP_DEBUGF(TCP_INPUT_DEBUG,
			    ("tcp_receive: removing %" U32_F ":%" U32_F
			     " from pcb->%s\n",
			     rte_be_to_cpu_32(seg_list->tcphdr->sent_seq),
			     rte_be_to_cpu_32(seg_list->tcphdr->sent_seq) +
			     TCP_TCPLEN(seg_list),
			     from_unacked ? "unacked" : "unsent"));

		next = seg_list;
		seg_list = seg_list->next;
		if (from_unacked)
			tcp_unacked_out(pcb, next);
		else
			tcp_unsent_out(pcb, next);

		clen = next->p->nb_segs;
		DPIP_DEBUGF(TCP_QLEN_DEBUG,
			    ("tcp_receive: queuelen %" TCPWNDSIZE_F " ... ",
			     (tcpwnd_size_t) pcb->snd_queuelen));
		DPIP_ASSERT("pcb->snd_queuelen >= next->p->nb_seg",
			    (pcb->snd_queuelen >= clen));

		pcb->snd_queuelen = (u16_t) (pcb->snd_queuelen - clen);
		ctx->recv_acked = (tcpwnd_size_t) (ctx->recv_acked + next->len);
		pcb->stats.acked += next->len;
		if (next->flags & TF_SEG_REXMIT)
			ctx->rexmit_acked = 1;
		else if (!(next->flags & TF_SEG_SACKED))	/* sampled then */
			ctx->rtt_xmit_us = RTE_MAX(ctx->rtt_xmit_us, next->xmit_us);
		if (!(next->flags & TF_SEG_SACKED))	/* delivered then */
			tcp_seg_delivered(pcb, ctx, next);
		tcp_seg_free(next);

		DPIP_DEBUGF(TCP_QLEN_DEBUG,
			    ("%" TCPWNDSIZE_F " (after freeing %s)\n",
			     (tcpwnd_size_t) pcb->snd_queuelen,
			     from_unacked ? "unacked" : "unsent"));
		if (pcb->snd_queuelen != 0) {
			DPIP_ASSERT("tcp_receive: valid queue length",
				    seg_list != NULL ||
				    (from_unacked ? pcb->unsent : pcb->unacked) != NULL);
		}
	}
	return seg_list;
}

/**
 * Called by tcp_process. Checks if the given segment is an ACK for outstanding
 * data, and if so frees the memory of the buffered data. Next, it places the
 * segment on any of the receive queues (pcb->recved or pcb->ooseq). A segment
 * kept out of order holds its own reference to the mbuf (tcp_seg_copy()).
 *
 * If the incoming segment constitutes an ACK for a segment that was used for RTT
 * estimation, the RTT is estimated here as well.
 *
 * Called from tcp_process().
 */
static void
tcp_receive(struct tcp_pcb *pcb, struct ip_data *ip_data_p,
	    struct tcp_in_ctx *ctx)
{
	u32_t right_wnd_edge;

	DPIP_ASSERT("tcp_receive: invalid pcb", pcb != NULL);
	DPIP_ASSERT("tcp_receive: wrong state", pcb->state >= ESTABLISHED);
	DPIP_ASSERT("tcp_receive: no ACK", ctx->flags & TCP_ACK);

	u32_t prior_lastack = pcb->lastack;
	/* a SYN's window is never scaled (RFC 7323 2.2), nor the SYN|ACK's
	   that completes a simultaneous open */
	u32_t wnd = ctx->was_syn ? ctx->tcphdr->rx_win :
		    (u32_t)SND_WND_SCALE(pcb, ctx->tcphdr->rx_win);

	ctx->now_us = sys_now_us();
	memset(&ctx->rs, 0, sizeof(ctx->rs));

	right_wnd_edge = pcb->snd_wnd + pcb->snd_wl2;

	/* Update window (RFC 9293 3.10.7.4).  Like Linux
	   (tcp_may_update_window), a segment with the same seq and ack
	   as the last update is still taken when it opens the window or
	   closes it completely: a peer whose application stopped
	   reading announces zero on a pure ACK.  An older segment, or an
	   ACK below snd_una, never counts, so a reordered one cannot close
	   the window. */
	if (TCP_SEQ_GEQ(ctx->ackno, pcb->lastack) &&
	    (TCP_SEQ_LT(pcb->snd_wl1, ctx->seqno) ||
	     (pcb->snd_wl1 == ctx->seqno &&
	      (TCP_SEQ_LT(pcb->snd_wl2, ctx->ackno) ||
	       (pcb->snd_wl2 == ctx->ackno &&
		(wnd > pcb->snd_wnd || wnd == 0)))))) {
		pcb->snd_wnd = wnd;
		/* keep track of the biggest window announced by the remote host to calculate
		   the maximum segment size */
		if (pcb->snd_wnd_max < pcb->snd_wnd) {
			pcb->snd_wnd_max = pcb->snd_wnd;
		}
		pcb->snd_wl1 = ctx->seqno;
		pcb->snd_wl2 = ctx->ackno;
		DPIP_DEBUGF(TCP_WND_DEBUG,
			    ("tcp_receive: window update %" TCPWNDSIZE_F
			     "\n", pcb->snd_wnd));
#if TCP_WND_DEBUG
	} else {
		if (pcb->snd_wnd != wnd) {
			DPIP_DEBUGF(TCP_WND_DEBUG,
				    ("tcp_receive: no window update lastack %"
				     U32_F " ctx->ackno %" U32_F
				     " wl1 %" U32_F " seqno %" U32_F
				     " wl2 %" U32_F "\n", pcb->lastack,
				     ctx->ackno, pcb->snd_wl1,
				     ctx->seqno, pcb->snd_wl2));
		}
#endif /* TCP_WND_DEBUG */
	}

	/* (From Stevens TCP/IP Illustrated Vol II, p970.) Its only a
	 * duplicate ack if:
	 * 1) It doesn't ACK new data
	 * 2) length of received packet is zero (i.e. no payload)
	 * 3) the advertised window hasn't changed
	 * 4) There is outstanding unacknowledged data (retransmission timer running)
	 * 5) The ACK is == biggest ACK sequence number so far seen (snd_una)
	 *
	 * If it passes all five, should process as a dupack:
	 * a) dupacks < 3: do nothing
	 * b) dupacks == 3: fast retransmit
	 * c) dupacks > 3: increase cwnd
	 *
	 * If it only passes 1-3, should reset dupack counter (and add to
	 * stats, which we don't do in dpIP)
	 *
	 * If it only passes 1, should reset dupack counter
	 *
	 */

	/* Clause 1 */
	if (TCP_SEQ_LEQ(ctx->ackno, pcb->lastack)) {
		/* Clause 2 */
		if (ctx->tcplen == 0) {
			/* Clause 3 */
			if (pcb->snd_wl2 + pcb->snd_wnd ==
			    right_wnd_edge) {
				/* Clause 4 */
				if (pcb->rtime >= 0) {
					/* Clause 5 */
					if (pcb->lastack == ctx->ackno) {
						if ((u8_t)
						    (pcb->dupacks + 1) >
						    pcb->dupacks) {
							++pcb->dupacks;
						}
						/* with SACK, RACK finds losses */
						if (pcb->dupacks > 3 &&
						    !(pcb->flags & TF_SACK) &&
						    !tcp_cc_owns_cwnd(pcb)) {
							/* Inflate the congestion window */
							TCP_WND_INC
							    (pcb->cwnd,
							     pcb->mss);
						}
						if (!(pcb->flags & TF_SACK) &&
						    (pcb->dupacks >= 3 ||
						     tcp_early_rexmit(pcb))) {
							/* Do fast retransmit (checked via TF_INFR, not via dupacks count) */
							tcp_rexmit_fast
							    (pcb);
						}
					}
				}
			}
		}
	} else
	    if (TCP_SEQ_BETWEEN
		(ctx->ackno, pcb->lastack + 1, pcb->snd_nxt)) {
		/* We come here when the ACK acknowledges new data. */
		tcpwnd_size_t acked;
		int partial = 0, recovered = 0;

		/* In fast recovery, an ACK that covers everything sent
		   before it began ends it, the congestion window down to
		   the slow start threshold; one that does not is partial
		   and, without SACK, the next hole is resent at once
		   (NewReno, RFC 6582 3.2).  With SACK, RACK finds the
		   holes (tcp_rack.c). */
		if (pcb->flags & TF_INFR) {
			if (TCP_SEQ_GEQ(ctx->ackno, pcb->recover)) {
				tcp_clear_flags(pcb, TF_INFR);
				tcp_cc_recovery_end(pcb);
				tcp_rack_recovery_end(pcb);
				recovered = 1;
			} else {
				partial = 1;
			}
		}

		/* Reset the number of retransmissions.  Not the RTO: it stays
		   backed off until an ACK brings an RTT sample (RFC 6298 5,
		   tcp_rtt_sample() below), which that of a resent segment
		   does not. */
		pcb->nrtx = 0;

		/* Record how much data this ACK acks */
		acked = (tcpwnd_size_t) (ctx->ackno - pcb->lastack);
		/* progress, not the answer to a 1-byte probe */
		if ((pcb->flags & TF_RXCLOSED) && acked >= pcb->mss)
			pcb->tmr = tcp_ticks;

		/* Reset the fast retransmit variables. */
		pcb->dupacks = 0;
		pcb->lastack = ctx->ackno;

		/* Without SACK, a partial ACK deflates the window by what
		   it acked, giving one segment back (RFC 6582 3.2 step 4);
		   the rest is tcp_cc_ack()'s, below. */
		if (partial && !(pcb->flags & TF_SACK) && !tcp_cc_owns_cwnd(pcb)) {
			pcb->cwnd = pcb->cwnd > acked ? pcb->cwnd - acked : pcb->mss;
			if (acked >= pcb->mss)
				TCP_WND_INC(pcb->cwnd, pcb->mss);
		}
		/* the window was just set: no growth from the ACK that
		   ends recovery */
		ctx->acked = recovered ? 0 : acked;
		DPIP_DEBUGF(TCP_INPUT_DEBUG,
			    ("tcp_receive: ACK for %" U32_F
			     ", unacked->seqno %" U32_F ":%" U32_F "\n",
			     ctx->ackno,
			     pcb->unacked !=
			     NULL ? rte_be_to_cpu_32(pcb->unacked->tcphdr->
					       sent_seq) : 0,
			     pcb->unacked !=
			     NULL ? rte_be_to_cpu_32(pcb->unacked->tcphdr->
					       sent_seq) +
			     TCP_TCPLEN(pcb->unacked) : 0));

		/* Remove segment from the unacknowledged list if the incoming
		   ACK acknowledges them. */
		pcb->unacked =
		    tcp_free_acked_segments(pcb, pcb->unacked, 1, ctx);
		/* We go through the ->unsent list to see if any of the segments
		   on the list are acknowledged by the ACK. This may seem
		   strange since an "unsent" segment shouldn't be acked. The
		   rationale is that dpIP puts all outstanding segments on the
		   ->unsent list after a retransmission, so these segments may
		   in fact have been sent once. */
		pcb->unsent =
		    tcp_free_acked_segments(pcb, pcb->unsent, 0, ctx);
		if (partial && !(pcb->flags & TF_SACK))
			tcp_rexmit_partial(pcb);

		/* If there's nothing left to acknowledge, stop the retransmit
		   timer, otherwise reset it to start again */
		if (pcb->unacked == NULL) {
			pcb->rtime = -1;
		} else {
			pcb->rtime = 0;
		}

		pcb->polltmr = 0;

		if (ip_current_is_v6(ip_data_p)) {
			/* Inform neighbor reachability of forward progress. */
			nd6_reachability_hint(ip6_current_src_addr
					      (ip_data_p));
		}

		pcb->snd_buf =
		    (tcpwnd_size_t) (pcb->snd_buf + ctx->recv_acked);
		/* the RTO episode ends once everything sent before it is
		   acknowledged */
		if ((pcb->flags & TF_RTO) && TCP_SEQ_GEQ(pcb->lastack, pcb->rto_end)) {
			tcp_clear_flags(pcb, TF_RTO);
			tcp_rack_recovery_end(pcb);
			tcp_cc_episode_end(pcb);
			if (pcb->cc->event != NULL)
				pcb->cc->event(pcb, TCP_CC_EVENT_RECOVERY_END);
		}
		/* End of ACK for new data processing. */
	}

	/* after the cumulative ACK (Linux's prior_fack): RACK would take
	   its segments, delivered below rack_fack, for reordering */
	tcp_sack_mark(pcb, ctx);

	/* RTT from the send time of the newest segment this ACK
	   covers that went out only once */
	struct tcp_cc_ack ack = {
		.now_us = ctx->now_us,
		.acked = ctx->acked,
		.delivered = ctx->delivered,
		.cwnd_limited = pcb->cwnd_limited,
	};
	u32_t lost = 0;

	if (ctx->rexmit_acked)
		ctx->rtt_xmit_us = 0;
	ctx->rtt_xmit_us = RTE_MAX(ctx->rtt_xmit_us, ctx->sack_xmit_us);
	if (ctx->rtt_xmit_us != 0) {
		ack.rtt_us = (u32_t)RTE_MIN(ack.now_us - ctx->rtt_xmit_us,
					    (uint64_t)UINT32_MAX);
		tcp_rtt_sample(pcb, ack.rtt_us);
		ctx->rtt_xmit_us = 0;
	}

	if (pcb->flags & TF_SACK) {
		tcp_tlp_process_ack(pcb, ctx->ackno,
				    ctx->dsack ? &ctx->dsack_right : NULL,
				    pcb->lastack == prior_lastack &&
				    ctx->tcplen == 0 && ctx->nsacks == 0);
		tcp_rack_dsack(pcb, ctx->dsack);
		if (ctx->dsack)
			tcp_cc_dsack(pcb, ctx->dsack_right, prior_lastack);
		lost = tcp_rack_detect_loss(pcb);
		if (pcb->lastack != prior_lastack)
			tcp_tlp_schedule(pcb);
	}
	/* the congestion window, now that losses are known */
	tcp_rate_gen(pcb, &ctx->rs);
	ack.rs = ctx->rs;
	ack.lost = lost;
	tcp_cc_ack(pcb, &ack, pcb->lastack != prior_lastack && lost == 0);

	/* If the incoming segment contains data, we must process it
	   further unless the pcb already received a FIN.
	   (RFC 793, chapter 3.9, "SEGMENT ARRIVES" in states CLOSE-WAIT, CLOSING,
	   LAST-ACK and TIME-WAIT: "Ignore the segment text.") */
	if ((ctx->tcplen > 0) && (pcb->state < CLOSE_WAIT)) {
		/* This code basically does three things:

		   +) If the incoming segment contains data that is the next
		   in-sequence data, this data is passed to the application. This
		   might involve trimming the first edge of the data. The rcv_nxt
		   variable and the advertised window are adjusted.

		   +) If the incoming segment has data that is above the next
		   sequence number expected (->rcv_nxt), the segment is placed on
		   the ->ooseq queue. This is done by finding the appropriate
		   place in the ->ooseq queue (which is ordered by sequence
		   number) and trim the segment in both ends if needed. An
		   immediate ACK is sent to indicate that we received an
		   out-of-sequence segment.

		   +) Finally, we check if the first segment on the ->ooseq queue
		   now is in sequence (i.e., if rcv_nxt >= ooseq->seqno). If
		   rcv_nxt > ooseq->seqno, we must trim the first edge of the
		   segment on ->ooseq before we adjust rcv_nxt. The data in the
		   segments that are now on sequence are chained onto the
		   incoming segment so that we only need to call the application
		   once.
		 */

		/* First, we check if we must trim the first edge. We have to do
		   this if the sequence number of the incoming segment is less
		   than rcv_nxt, and the sequence number plus the length of the
		   segment is larger than rcv_nxt. */
		if (TCP_SEQ_BETWEEN
		    (pcb->rcv_nxt, ctx->seqno + 1,
		     ctx->seqno + ctx->tcplen - 1)) {
			u32_t off = pcb->rcv_nxt - ctx->seqno;

			DPIP_ASSERT("mbuf too short!",
				    rte_pktmbuf_pkt_len(ctx->inseg.p) >= off);
			ctx->inseg.len -= off;
			tcp_chain_adj(ctx->inseg.p, off);
			ctx->inseg.tcphdr->sent_seq = ctx->seqno = pcb->rcv_nxt;
		} else {
			if (TCP_SEQ_LT(ctx->seqno, pcb->rcv_nxt)) {
				/* the whole segment is < rcv_nxt */
				/* must be a duplicate of a packet that has already been correctly handled */

				DPIP_DEBUGF(TCP_INPUT_DEBUG,
					    ("tcp_receive: duplicate seqno %"
					     U32_F "\n", ctx->seqno));
				tcp_ack_now(pcb);
			}
		}

		/* The sequence number must be within the window (above rcv_nxt
		   and below rcv_nxt + rcv_wnd) in order to be further
		   processed. */
		if (TCP_SEQ_BETWEEN(ctx->seqno, pcb->rcv_nxt,
				    pcb->rcv_nxt + pcb->rcv_wnd - 1)) {
			u32_t room = pcb->rcv_nxt + pcb->rcv_wnd - ctx->seqno;

			/* Keep only what fits the window, in order or queued. */
			if (TCP_TCPLEN(&ctx->inseg) > room) {
				TCPH_FLAGS_SET(ctx->inseg.tcphdr,
					       TCPH_FLAGS(ctx->inseg.tcphdr) &
					       ~(unsigned int)TCP_FIN);
				ctx->inseg.len = (u16_t)room;
				pbuf_realloc(ctx->inseg.p, ctx->inseg.len);
			}
			if (pcb->rcv_nxt == ctx->seqno) {
				int gap = pcb->ooseq != NULL;

				/* The incoming segment is the next in sequence.  Like a
				   queued one it frees what it covers and is cut where
				   the next queued segment starts. */
				if (pcb->ooseq != NULL) {
					tcp_oos_insert_segment(pcb, &ctx->inseg, pcb->ooseq, ctx);
					pcb->ooseq = ctx->inseg.next;
					ctx->inseg.next = NULL;
				}
				ctx->tcplen = TCP_TCPLEN(&ctx->inseg);

				pcb->rcv_nxt = ctx->seqno + ctx->tcplen;

				/* Update the receiver's (our) window. */
				DPIP_ASSERT("tcp_receive: tcplen > rcv_wnd",
					    pcb->rcv_wnd >= ctx->tcplen);
				pcb->rcv_wnd -= ctx->tcplen;

				tcp_update_rcv_ann_wnd(pcb);

				/* If there is data in the segment, we make preparations to
				   pass this up to the application. The ->recv_data variable
				   is used for holding the pbuf that goes to the
				   application. The code for reassembling out-of-sequence data
				   chains its data on this pbuf as well.

				   If the segment was a FIN, we set the TF_GOT_FIN flag that will
				   be used to indicate to the application that the remote side has
				   closed its end of the connection. */
				if (rte_pktmbuf_pkt_len(ctx->inseg.p) > 0) {
					ctx->recv_data = ctx->inseg.p;
					/* Since this pbuf now is the responsibility of the
					   application, we delete our reference to it so that we won't
					   (mistakenly) deallocate it. */
					ctx->inseg.p = NULL;
				}
				if (TCPH_FLAGS(ctx->inseg.tcphdr) & TCP_FIN) {
					DPIP_DEBUGF(TCP_INPUT_DEBUG,
						    ("tcp_receive: received FIN.\n"));
					pcb->recv_flags |= TF_GOT_FIN;
				}

				/* We now check if we have segments on the ->ooseq queue that
				   are now in sequence. */
				while (pcb->ooseq != NULL &&
				       pcb->ooseq->tcphdr->sent_seq ==
				       pcb->rcv_nxt) {

					struct tcp_seg *cseg = pcb->ooseq;
					ctx->seqno = pcb->ooseq->tcphdr->sent_seq;
					pcb->ooseq_mbufs -= cseg->p->nb_segs;

					pcb->rcv_nxt += TCP_TCPLEN(cseg);
					DPIP_ASSERT
					    ("tcp_receive: ooseq tcplen > rcv_wnd",
					     pcb->rcv_wnd >= TCP_TCPLEN(cseg));
					pcb->rcv_wnd -= TCP_TCPLEN(cseg);

					tcp_update_rcv_ann_wnd(pcb);

					if (rte_pktmbuf_pkt_len(cseg->p) > 0) {
						/* Chain this mbuf onto the data we will pass to the
						   application (pkt_len is 32 bits, the window fits) */
						if (ctx->recv_data) {
							rte_pktmbuf_chain(ctx->
									  recv_data,
									  cseg->
									  p);
						} else {
							ctx->recv_data =
							    cseg->p;
						}
						cseg->p = NULL;
					}
					if (TCPH_FLAGS(cseg->tcphdr) & TCP_FIN) {
						DPIP_DEBUGF(TCP_INPUT_DEBUG,
							    ("tcp_receive: dequeued FIN.\n"));
						pcb->recv_flags |= TF_GOT_FIN;
					}

					pcb->ooseq = cseg->next;
					tcp_seg_free(cseg);
				}
				if (pcb->flags & TF_SACK) {
					if (pcb->ooseq != NULL) {
						/* Some segments may have been removed from ooseq, let's remove all SACKs that
						   describe anything before the new beginning of that list. */
						tcp_remove_sacks_lt(pcb,
								    pcb->ooseq->
								    tcphdr->
								    sent_seq);
					} else if (DPIP_TCP_SACK_VALID(pcb, 0)) {
						/* ooseq has been cleared. Nothing to SACK */
						memset(pcb->rcv_sacks, 0,
						       sizeof(pcb->rcv_sacks));
					}
				}

				/* Acknowledge the segment(s): at once if they fill a
				   gap or part of one (RFC 5681 4.2), the ACK that the
				   sender's recovery waits for. */
				if (gap)
					tcp_ack_now(pcb);
				else
					tcp_ack(pcb);

				if (DPIP_TCP_SACK_VALID(pcb, 0)) {
					/* Normally the ACK for the data received could be piggy-backed on a data packet,
					   but dpIP currently does not support including SACKs in data packets. So we force
					   it to respond with an empty ACK packet (only if there is at least one SACK to be sent).
					   NOTE: tcp_send_empty_ack() on success clears the ACK flags (set by tcp_ack()) */
					tcp_send_empty_ack(pcb);
				}
				if (ip_current_is_v6(ip_data_p)) {
					/* Inform neighbor reachability of forward progress. */
					nd6_reachability_hint
					    (ip6_current_src_addr(ip_data_p));
				}

			} else {
				/* We get here if the incoming segment is out-of-sequence.
				   We queue the segment on the ->ooseq queue. */
				if (!tcp_ooseq_room(pcb, ctx->inseg.p)) {
					/* dropped: the sender retransmits */
					TCP_STATS_INC(tcp.memerr);
				} else if (pcb->ooseq == NULL) {
					pcb->ooseq =
					    tcp_seg_copy(&(ctx->inseg));
					if (pcb->ooseq != NULL)
						pcb->ooseq_mbufs = pcb->ooseq->p->nb_segs;
					if (pcb->ooseq != NULL && (pcb->flags & TF_SACK)) {
						/* All the SACKs should be invalid, so we can simply store the most recent one: */
						pcb->rcv_sacks[0].left =
						    ctx->seqno;
						pcb->rcv_sacks[0].right =
						    ctx->seqno + ctx->inseg.len;
					}
				} else {
					/* If the queue is not empty, we walk through the queue and
					   try to find a place where the sequence number of the
					   incoming segment is between the sequence numbers of the
					   previous and the next segment on the ->ooseq queue. That is
					   the place where we put the incoming segment. If needed, we
					   trim the second edges of the previous and the incoming
					   segment so that it will fit into the sequence.

					   If the incoming segment has the same sequence number as a
					   segment on the ->ooseq queue, we discard the segment that
					   contains less data. */

					/* This is the left edge of the lowest possible SACK range.
					   It may start before the newly received segment (possibly adjusted below). */
					u32_t sackbeg = pcb->ooseq->tcphdr->sent_seq;
					struct tcp_seg *next, *prev = NULL;
					for (next = pcb->ooseq; next != NULL;
					     next = next->next) {
						if (ctx->seqno ==
						    next->tcphdr->sent_seq) {
							/* The sequence number of the incoming segment is the
							   same as the sequence number of the segment on
							   ->ooseq. We check the lengths to see which one to
							   discard. */
							if (ctx->inseg.len >
							    next->len) {
								struct tcp_seg
								    *cseg;

								/* If next segment is the last segment in ooseq
								   and smaller than inseg, that means it has been
								   trimmed before to fit our window, so we just
								   break here. */
								if (next->
								    next ==
								    NULL) {
									break;
								}

								/* The incoming segment is larger than the old
								   segment. We replace some segments with the new
								   one. */
								cseg =
								    tcp_seg_copy
								    (&
								     (ctx->
								      inseg));
								if (cseg !=
								    NULL) {
									if (prev
									    !=
									    NULL)
									{
										prev->
										    next
										    =
										    cseg;
									} else {
										pcb->
										    ooseq
										    =
										    cseg;
									}
									tcp_oos_insert_segment
									    (pcb, cseg,
									     next,
									     ctx);
								}
								break;
							} else {
								/* Either the lengths are the same or the incoming
								   segment was smaller than the old one; in either
								   case, we ditch the incoming segment. */
								break;
							}
						} else {
							if (prev == NULL) {
								if (TCP_SEQ_LT
								    (ctx->seqno,
								     next->
								     tcphdr->
								     sent_seq)) {
									/* The sequence number of the incoming segment is lower
									   than the sequence number of the first segment on the
									   queue. We put the incoming segment first on the
									   queue. */
									struct
									    tcp_seg
									    *cseg
									    =
									    tcp_seg_copy
									    (&
									     (ctx->
									      inseg));
									if (cseg
									    !=
									    NULL)
									{
										pcb->
										    ooseq
										    =
										    cseg;
										tcp_oos_insert_segment
										    (pcb, cseg,
										     next,
										     ctx);
									}
									break;
								}
							} else {
								if (TCP_SEQ_BETWEEN(ctx->seqno, prev->tcphdr->sent_seq + 1, next->tcphdr->sent_seq - 1)) {
									/* The sequence number of the incoming segment is in
									   between the sequence numbers of the previous and
									   the next segment on ->ooseq. We trim the previous
									   segment, delete next segments that included in received segment
									   and trim received, if needed. */
									struct
									    tcp_seg
									    *cseg
									    =
									    tcp_seg_copy
									    (&
									     (ctx->
									      inseg));
									if (cseg
									    !=
									    NULL)
									{
										if (TCP_SEQ_GT(prev->tcphdr->sent_seq + prev->len, ctx->seqno)) {
											/* We need to trim the prev segment. */
											tcp_ooseq_cut(pcb, prev,
												      (u16_t)(ctx->seqno - prev->tcphdr->sent_seq));
										}
										prev->
										    next
										    =
										    cseg;
										tcp_oos_insert_segment
										    (pcb, cseg,
										     next,
										     ctx);
									}
									break;
								}
							}

							/* The new segment goes after the 'next' one. If there is a "hole" in sequence numbers
							   between 'prev' and the beginning of 'next', we want to move sackbeg. */
							if (prev != NULL
							    && prev->tcphdr->
							    sent_seq + prev->len !=
							    next->tcphdr->
							    sent_seq) {
								sackbeg =
								    next->
								    tcphdr->
								    sent_seq;
							}

							/* We don't use 'prev' below, so let's set it to current 'next'.
							   This way even if we break the loop below, 'prev' will be pointing
							   at the segment right in front of the newly added one. */
							prev = next;

							/* If the "next" segment is the last segment on the
							   ooseq queue, we add the incoming segment to the end
							   of the list. */
							if (next->next == NULL
							    && TCP_SEQ_GT(ctx->
									  seqno,
									  next->
									  tcphdr->
									  sent_seq))
							{
								if (TCPH_FLAGS
								    (next->
								     tcphdr) &
								    TCP_FIN) {
									/* segment "next" already contains all data */
									break;
								}
								next->next =
								    tcp_seg_copy
								    (&
								     (ctx->
								      inseg));
								if (next->
								    next !=
								    NULL) {
									pcb->ooseq_mbufs += next->next->p->nb_segs;
									if (TCP_SEQ_GT(next->tcphdr->sent_seq + next->len, ctx->seqno)) {
										/* We need to trim the last segment. */
										tcp_ooseq_cut(pcb, next,
											      (u16_t)(ctx->seqno - next->tcphdr->sent_seq));
									}
								}
								break;
							}
						}
					}

					if (pcb->flags & TF_SACK) {
						if (prev == NULL) {
							/* The new segment is at the beginning, unless its copy failed. */
							next = pcb->ooseq;
							sackbeg = next->tcphdr->sent_seq;
						} else if (prev->next != NULL) {
							/* The new segment was added after 'prev'. If there is a "hole" between 'prev' and 'prev->next',
							   we need to move sackbeg. After that we should find the right edge. */
							next = prev->next;
							if (prev->tcphdr->
							    sent_seq + prev->len !=
							    next->tcphdr->
							    sent_seq) {
								sackbeg =
								    next->
								    tcphdr->
								    sent_seq;
							}
						} else {
							next = NULL;
						}
						if (next != NULL) {
							u32_t sackend =
							    next->tcphdr->sent_seq;
							for (;
							     (next != NULL)
							     && (sackend ==
								 next->tcphdr->
								 sent_seq);
							     next =
							     next->next) {
								sackend +=
								    next->len;
							}
							tcp_add_sack(pcb,
								     sackbeg,
								     sackend);
						}
					}
				}

				/* We send the ACK packet after we've (potentially) dealt with SACKs,
				   so they can be included in the acknowledgment. */
				tcp_send_empty_ack(pcb);
			}
			tcp_ooseq_check(pcb);
		} else {
			/* The incoming segment is not within the window. */
			tcp_send_empty_ack(pcb);
		}
	} else if (ctx->tcplen > 0) {
		/* Data or FIN in CLOSE_WAIT and later; tcp_process already checked
		   empty segments, which into a zero window must not draw an ACK. */
		if (!TCP_SEQ_BETWEEN
		    (ctx->seqno, pcb->rcv_nxt,
		     pcb->rcv_nxt + pcb->rcv_wnd - 1)) {
			tcp_ack_now(pcb);
		}
	}
}

static u32_t tcp_opt_be32(const u8_t *o)
{
	u32_t v;

	memcpy(&v, o, sizeof(v));
	return rte_be_to_cpu_32(v);
}

/**
 * Reads the n bytes of options o of the incoming segment into ctx, up to
 * the first malformed one.
 */
static void tcp_parseopt(struct tcp_in_ctx *ctx, const u8_t *o, u16_t n)
{
	u16_t i, k, len;

	ctx->has_mss = ctx->has_ws = ctx->has_ts = ctx->sack_perm = 0;
	ctx->nsacks = 0;
	for (i = 0; i < n; i += len) {
		u8_t kind = o[i];

		if (kind == DPIP_TCP_OPT_EOL)
			return;
		if (kind == DPIP_TCP_OPT_NOP) {
			len = 1;
			continue;
		}
		if (i + 1 >= n || (len = o[i + 1]) < 2 || i + len > n)
			return;
		switch (kind) {
		case DPIP_TCP_OPT_MSS:
			if (len != DPIP_TCP_OPT_LEN_MSS)
				return;
			ctx->has_mss = 1;
			ctx->mss = (u16_t)(o[i + 2] << 8 | o[i + 3]);
			break;
		case DPIP_TCP_OPT_WS:
			if (len != DPIP_TCP_OPT_LEN_WS)
				return;
			ctx->has_ws = 1;
			ctx->ws = o[i + 2];
			break;
		case DPIP_TCP_OPT_TS:
			if (len != DPIP_TCP_OPT_LEN_TS)
				return;
			ctx->has_ts = 1;
			ctx->tsval = tcp_opt_be32(&o[i + 2]);
			break;
		case DPIP_TCP_OPT_SACK_PERM:
			if (len != DPIP_TCP_OPT_LEN_SACK_PERM)
				return;
			ctx->sack_perm = 1;
			break;
		case DPIP_TCP_OPT_SACK:
			if (len < 10 || (len - 2) % 8 != 0)
				return;
			for (k = i + 2; k < i + len; k += 8) {
				u32_t left = tcp_opt_be32(&o[k]);
				u32_t right = tcp_opt_be32(&o[k + 4]);

				if (ctx->nsacks < RTE_DIM(ctx->sacks) &&
				    TCP_SEQ_LT(left, right)) {
					ctx->sacks[ctx->nsacks].left = left;
					ctx->sacks[ctx->nsacks].right = right;
					ctx->nsacks++;
				}
			}
			break;
		}
	}
}

/**
 * Takes the incoming segment's options into pcb: its timestamp, and a
 * SYN's MSS, window scale and SACK permitted.
 */
static void tcp_applyopt(struct tcp_pcb *pcb, const struct tcp_in_ctx *ctx)
{
	if (ctx->has_ts) {
		if (ctx->flags & TCP_SYN) {
			pcb->ts_recent = ctx->tsval;
			/* Enable sending timestamps in every segment now that we know
			   the remote host supports it. */
			tcp_set_flags(pcb, TF_TIMESTAMP);
		} else if (TCP_SEQ_BETWEEN(pcb->ts_lastacksent, ctx->seqno,
					   ctx->seqno + ctx->tcplen)) {
			pcb->ts_recent = ctx->tsval;
		}
	}
	if (!(ctx->flags & TCP_SYN))
		return;
	/* Only a SYN's MSS counts (RFC 9293 3.7.1), within TCP_MIN_MSS..DPIP_TCP_MSS
	   and the route's MTU. */
	if (ctx->has_mss)
		pcb->mss = tcp_eff_send_mss((u16_t)RTE_MAX(RTE_MIN((unsigned)ctx->mss, (unsigned)DPIP_TCP_MSS),
							   TCP_MIN_MSS), &pcb->local_ip, &pcb->remote_ip);
	/* not on a retransmitted SYN */
	if (ctx->has_ws && !(pcb->flags & TF_WND_SCALE)) {
		pcb->snd_scale = (u8_t)RTE_MIN(ctx->ws, 14U);
		pcb->rcv_scale = TCP_RCV_SCALE;
		tcp_set_flags(pcb, TF_WND_SCALE);
		/* window scaling is enabled, we can use the full receive window */
		DPIP_ASSERT("window not at default value",
			    pcb->rcv_wnd == TCPWND_MIN16(TCP_WND));
		DPIP_ASSERT("window not at default value",
			    pcb->rcv_ann_wnd == TCPWND_MIN16(TCP_WND));
		pcb->rcv_wnd = pcb->rcv_ann_wnd = TCP_WND;
	}
	if (ctx->sack_perm)
		tcp_set_flags(pcb, TF_SACK);
}

void tcp_trigger_input_pcb_close(struct tcp_pcb *pcb)
{
	pcb->recv_flags |= TF_CLOSED;
}

/**
 * Called by tcp_receive() to add new SACK entry.
 *
 * The new SACK entry will be placed at the beginning of rcv_sacks[], as the newest one.
 * Existing SACK entries will be "pushed back", to preserve their order.
 * This is the behavior described in RFC 2018, section 4.
 *
 * @param pcb the tcp_pcb for which a segment arrived
 * @param left the left side of the SACK (the first sequence number)
 * @param right the right side of the SACK (the first sequence number past this SACK)
 */
static void tcp_add_sack(struct tcp_pcb *pcb, u32_t left, u32_t right)
{
	u8_t i;
	u8_t unused_idx;

	if ((pcb->flags & TF_SACK) == 0 || !TCP_SEQ_LT(left, right)) {
		return;
	}

	/* First, let's remove all SACKs that are no longer needed (because they overlap with the newest one),
	   while moving all other SACKs forward.
	   We run this loop for all entries, until we find the first invalid one.
	   There is no point checking after that. */
	for (i = unused_idx = 0;
	     (i < DPIP_TCP_MAX_SACK_NUM) && DPIP_TCP_SACK_VALID(pcb, i); ++i) {
		/* We only want to use SACK at [i] if it doesn't overlap with left:right range.
		   It does not overlap if its right side is before the newly added SACK,
		   or if its left side is after the newly added SACK.
		   NOTE: The equality should not really happen, but it doesn't hurt. */
		if (TCP_SEQ_LEQ(pcb->rcv_sacks[i].right, left)
		    || TCP_SEQ_LEQ(right, pcb->rcv_sacks[i].left)) {
			if (unused_idx != i) {
				/* We don't need to copy if it's already in the right spot */
				pcb->rcv_sacks[unused_idx] = pcb->rcv_sacks[i];
			}
			++unused_idx;
		}
	}

	/* Now 'unused_idx' is the index of the first invalid SACK entry,
	   anywhere between 0 (no valid entries) and DPIP_TCP_MAX_SACK_NUM (all entries are valid).
	   We want to clear this and all following SACKs.
	   However, we will be adding another one in the front (and shifting everything else back).
	   So let's just iterate from the back, and set each entry to the one to the left if it's valid,
	   or to 0 if it is not. */
	for (i = DPIP_TCP_MAX_SACK_NUM - 1; i > 0; --i) {
		/* [i] is the index we are setting, and the value should be at index [i-1],
		   or 0 if that index is unused (>= unused_idx). */
		if (i - 1 >= unused_idx) {
			/* [i-1] is unused. Let's clear [i]. */
			pcb->rcv_sacks[i].left = pcb->rcv_sacks[i].right = 0;
		} else {
			pcb->rcv_sacks[i] = pcb->rcv_sacks[i - 1];
		}
	}

	/* And now we can store the newest SACK */
	pcb->rcv_sacks[0].left = left;
	pcb->rcv_sacks[0].right = right;
}

/**
 * Called to remove a range of SACKs.
 *
 * SACK entries will be removed or adjusted to not acknowledge any sequence
 * numbers that are less than 'seq' passed. It not only invalidates entries,
 * but also moves all entries that are still valid to the beginning.
 *
 * @param pcb the tcp_pcb to modify
 * @param seq the lowest sequence number to keep in SACK entries
 */
static void tcp_remove_sacks_lt(struct tcp_pcb *pcb, u32_t seq)
{
	u8_t i;
	u8_t unused_idx;

	/* We run this loop for all entries, until we find the first invalid one.
	   There is no point checking after that. */
	for (i = unused_idx = 0;
	     (i < DPIP_TCP_MAX_SACK_NUM) && DPIP_TCP_SACK_VALID(pcb, i); ++i) {
		/* We only want to use SACK at index [i] if its right side is > 'seq'. */
		if (TCP_SEQ_GT(pcb->rcv_sacks[i].right, seq)) {
			if (unused_idx != i) {
				/* We only copy it if it's not in the right spot already. */
				pcb->rcv_sacks[unused_idx] = pcb->rcv_sacks[i];
			}
			/* NOTE: It is possible that its left side is < 'seq', in which case we should adjust it. */
			if (TCP_SEQ_LT(pcb->rcv_sacks[unused_idx].left, seq)) {
				pcb->rcv_sacks[unused_idx].left = seq;
			}
			++unused_idx;
		}
	}

	/* We also need to invalidate everything from 'unused_idx' till the end */
	for (i = unused_idx; i < DPIP_TCP_MAX_SACK_NUM; ++i) {
		pcb->rcv_sacks[i].left = pcb->rcv_sacks[i].right = 0;
	}
}

