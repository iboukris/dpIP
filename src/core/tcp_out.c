/**
 * @file
 * Transmission Control Protocol, outgoing traffic
 *
 * The output functions of TCP.
 *
 * There are two distinct ways for TCP segments to get sent:
 * - queued data: these are segments transferring data or segments containing
 *   SYN or FIN (which both count as one sequence number). They are created as
 *   an mbuf together with a struct tcp_seg and enqueued to the
 *   unsent list of the pcb. They are sent by tcp_output:
 *   - @ref tcp_write : creates data segments
 *   - @ref tcp_split_unsent_seg : splits a data segment
 *   - @ref tcp_enqueue_flags : creates SYN-only or FIN-only segments
 *   - @ref tcp_output / tcp_output_segment : finalize the tcp header
 *      (e.g. sequence numbers, options, checksum) and output to IP
 *   - the various tcp_rexmit functions shuffle around segments between the
 *     unsent an unacked lists to retransmit them
 *   - tcp_create_segment allocates the segment for these functions
 * - direct send: these segments don't contain data but control the connection
 *   behaviour. They are created as pbuf only and sent directly without
 *   enqueueing them:
 *   - @ref tcp_send_empty_ack sends an ACK-only segment
 *   - @ref tcp_rst sends a RST segment
 *   - @ref tcp_keepalive sends a keepalive segment
 *   - @ref tcp_zero_window_probe sends a window probe segment
 *   - tcp_output_alloc_header allocates a header-only pbuf for these functions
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

#include "dpip/priv/tcp_priv.h"
#include "dpip/memp.h"
#include "dpip/ip_addr.h"
#include "dpip/netif.h"
#include "dpip/inet_chksum.h"
#include "dpip/stats.h"
#include "dpip/ip6.h"
#include "dpip/ip6_addr.h"
#include "dpip/sys.h"
#include "dpip/tcp_cc.h"
#include "dpip/init.h"

#include <string.h>

/* Forward declarations.*/
static err_t tcp_output_segment(struct tcp_seg *seg, struct tcp_pcb *pcb,
				struct netif *netif);
static err_t tcp_output_control_segment_netif(const struct tcp_pcb *pcb,
					      struct rte_mbuf *p,
					      const ip_addr_t * src,
					      const ip_addr_t * dst,
					      struct netif *netif);

/* tcp_route: common code that returns a fixed bound netif or calls ip_route */
static struct netif *tcp_route(const struct tcp_pcb *pcb, const ip_addr_t *src,
			       const ip_addr_t *dst)
{
	if ((pcb != NULL) && (pcb->netif_idx != NETIF_NO_INDEX)) {
		return netif_get_by_index(pcb->netif_idx);
	} else {
		return ip_route(src, dst);
	}
}

/**
 * Create a TCP segment with prefilled header.
 *
 * Called by @ref tcp_write, @ref tcp_enqueue_flags and @ref tcp_split_unsent_seg
 *
 * @param pcb Protocol control block for the TCP connection.
 * @param p pbuf that is used to hold the TCP header.
 * @param hdrflags TCP flags for header.
 * @param seqno TCP sequence number of this packet
 * @param optflags options to include in TCP header
 * @return a new tcp_seg pointing to p, or NULL.
 * The TCP header is filled in except ackno and wnd.
 * p is freed on failure.
 */
static struct tcp_seg *tcp_create_segment(const struct tcp_pcb *pcb,
					  struct rte_mbuf *p, u8_t hdrflags,
					  u32_t seqno, u8_t optflags)
{
	struct tcp_seg *seg;
	u8_t optlen;

	DPIP_ASSERT("tcp_create_segment: invalid pcb", pcb != NULL);
	DPIP_ASSERT("tcp_create_segment: invalid pbuf", p != NULL);

	optlen = DPIP_TCP_OPT_LENGTH(optflags);

	if ((seg = (struct tcp_seg *)memp_malloc(MEMP_TCP_SEG)) == NULL) {
		DPIP_DEBUGF(TCP_OUTPUT_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
			    ("tcp_create_segment: no memory.\n"));
		rte_pktmbuf_free(p);
		return NULL;
	}
	seg->flags = optflags;
	seg->next = NULL;
	seg->p = p;
	seg->xmit_us = 0;	/* never sent */
	seg->rs_delivered_us = 0;
	DPIP_ASSERT("p->tot_len >= optlen", rte_pktmbuf_pkt_len(p) >= optlen);
	seg->len = rte_pktmbuf_pkt_len(p) - optlen;

	/* build TCP header */
	if (rte_pktmbuf_prepend(p, TCP_HLEN) == NULL) {
		DPIP_DEBUGF(TCP_OUTPUT_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
			    ("tcp_create_segment: no room for TCP header in pbuf.\n"));
		TCP_STATS_INC(tcp.err);
		tcp_seg_free(seg);
		return NULL;
	}
	seg->tcphdr = rte_pktmbuf_mtod(seg->p, struct tcp_hdr *);
	seg->tcphdr->src_port = rte_cpu_to_be_16(pcb->local_port);
	seg->tcphdr->dst_port = rte_cpu_to_be_16(pcb->remote_port);
	seg->tcphdr->sent_seq = rte_cpu_to_be_32(seqno);
	/* ackno is set in tcp_output */
	TCPH_HDRLEN_FLAGS_SET(seg->tcphdr, (5 + optlen / 4), hdrflags);
	/* wnd and chksum are set in tcp_output */
	seg->tcphdr->tcp_urp = 0;
	return seg;
}

/** Checks if tcp_write is allowed or not (checks state, snd_buf and snd_queuelen).
 *
 * @param pcb the tcp pcb to check for
 * @param len length of data to send (checked against snd_buf)
 * @return ERR_OK if tcp_write is allowed to proceed, another err_t otherwise
 */
static err_t tcp_write_checks(struct tcp_pcb *pcb, u32_t len)
{
	DPIP_ASSERT("tcp_write_checks: invalid pcb", pcb != NULL);

	/* connection is in invalid state for data transmission? */
	if ((pcb->state != ESTABLISHED) &&
	    (pcb->state != CLOSE_WAIT) && (pcb->state != SYN_RCVD)) {
		DPIP_DEBUGF(TCP_OUTPUT_DEBUG | DPIP_DBG_STATE |
			    DPIP_DBG_LEVEL_SEVERE,
			    ("tcp_write() called in invalid state\n"));
		return ERR_CONN;
	} else if (len == 0) {
		return ERR_OK;
	}

	/* fail on too much data */
	if (len > pcb->snd_buf) {
		DPIP_DEBUGF(TCP_OUTPUT_DEBUG | DPIP_DBG_LEVEL_SEVERE,
			    ("tcp_write: too much data (len=%" U32_F
			     " > snd_buf=%" TCPWNDSIZE_F ")\n", len,
			     pcb->snd_buf));
		tcp_set_flags(pcb, TF_NAGLEMEMERR);
		return ERR_MEM;
	}

	DPIP_DEBUGF(TCP_QLEN_DEBUG,
		    ("tcp_write: queuelen: %" TCPWNDSIZE_F "\n",
		     (tcpwnd_size_t) pcb->snd_queuelen));

	/* If total number of pbufs on the unsent/unacked queues exceeds the
	 * configured maximum, return an error */
	if (pcb->snd_queuelen >= TCP_SND_QUEUELEN) {
		DPIP_DEBUGF(TCP_OUTPUT_DEBUG | DPIP_DBG_LEVEL_SEVERE,
			    ("tcp_write: too long queue %" U16_F " (max %" U16_F
			     ")\n", pcb->snd_queuelen,
			     (u16_t) TCP_SND_QUEUELEN));
		TCP_STATS_INC(tcp.memerr);
		tcp_set_flags(pcb, TF_NAGLEMEMERR);
		return ERR_MEM;
	}
	if (pcb->snd_queuelen != 0) {
		DPIP_ASSERT
		    ("tcp_write: pbufs on queue => at least one queue non-empty",
		     pcb->unacked != NULL || pcb->unsent != NULL);
	} else {
		DPIP_ASSERT("tcp_write: no pbufs on queue => both queues empty",
			    pcb->unacked == NULL && pcb->unsent == NULL);
	}
	return ERR_OK;
}

/**
 * @ingroup tcp_raw
 * Queue len bytes from arg for transmission; the data is copied into
 * stack-owned mbufs.  Nothing is transmitted until tcp_output() runs
 * (or input processing/timers trigger it).
 *
 * Small writes are merged: if the last unsent segment was never sent and
 * has room below the MSS, the new data goes into it (into the tailroom of
 * its last mbuf, or chained) instead of starting a segment.
 *
 * @param apiflags TCP_WRITE_FLAG_MORE: more data follows, do not set PSH
 *                 on the last segment.  TCP_WRITE_FLAG_COPY is implied.
 * @return ERR_OK, ERR_MEM (send buffer or queue full, or out of mbufs:
 *         retry from the sent callback), ERR_CONN (bad state),
 *         ERR_ARG.
 */
err_t tcp_write(struct tcp_pcb *pcb, const void *arg, u32_t len, u8_t apiflags)
{
	struct tcp_seg *last_unsent = NULL, *queue = NULL, *tail = NULL;
	struct rte_mbuf *concat = NULL, *tailroom = NULL;
	u32_t pos = 0;
	u16_t fill = 0, queuelen, mss_local;
	u8_t optflags = 0, optlen;
	err_t err;

	DPIP_ERROR("tcp_write: invalid pcb", pcb != NULL, return ERR_ARG);
	DPIP_ERROR("tcp_write: invalid data", arg != NULL, return ERR_ARG);
	err = tcp_write_checks(pcb, len);
	if (err != ERR_OK)
		return err;
	queuelen = pcb->snd_queuelen;

	/* never build segments bigger than half the largest window seen */
	mss_local = RTE_MIN(pcb->mss, TCPWND_MIN16(pcb->snd_wnd_max / 2));
	if (mss_local == 0)
		mss_local = pcb->mss;
	if (pcb->flags & TF_TIMESTAMP) {
		optflags = TF_SEG_OPTS_TS;
		optlen = DPIP_TCP_OPT_LENGTH(TF_SEG_OPTS_TS);
		mss_local = RTE_MAX(mss_local, optlen + 1);
	} else {
		optlen = DPIP_TCP_OPT_LENGTH(0);
	}

	/* Fill up the last unsent segment first. */
	if (pcb->unsent != NULL) {
		u16_t space, used;

		last_unsent = tcp_unsent_last(pcb);
		used = last_unsent->len +
		       DPIP_TCP_OPT_LENGTH(last_unsent->flags);
		space = mss_local > used ? mss_local - used : 0;
		/* Not into one sent before and requeued (lost, or a probe):
		   it may end below snd_lbb, where the new data belongs, and
		   then that sequence range would never be sent. */
		if (last_unsent->xmit_us != 0)
			space = 0;
		if (space > 0 && last_unsent->len > 0 && len > 0) {
			u16_t seglen = (u16_t)RTE_MIN((u32_t)space, len);
			struct rte_mbuf *last = rte_pktmbuf_lastseg(last_unsent->p);

			if (rte_pktmbuf_tailroom(last) >= seglen) {
				/* unsent, so nobody else references the data */
				tailroom = last;
				fill = seglen;
			} else {
				concat = pbuf_alloc(seglen);
				if (concat == NULL)
					goto memerr;
				memcpy(rte_pktmbuf_mtod(concat, u8_t *), arg, seglen);
				queuelen++;
			}
			pos = seglen;
		}
	}

	/* Then new segments, collected locally so a failure leaves pcb intact. */
	while (pos < len) {
		struct rte_mbuf *p;
		struct tcp_seg *seg;
		u16_t seglen = (u16_t)RTE_MIN(len - pos, (u32_t)(mss_local - optlen));

		p = pbuf_alloc(seglen + optlen);
		if (p == NULL)
			goto memerr;
		memcpy(rte_pktmbuf_mtod(p, u8_t *) + optlen, (const u8_t *)arg + pos, seglen);
		if (++queuelen > TCP_SND_QUEUELEN) {
			DPIP_DEBUGF(TCP_OUTPUT_DEBUG, ("tcp_write: queue too long %" U16_F "\n", queuelen));
			rte_pktmbuf_free(p);
			goto memerr;
		}
		seg = tcp_create_segment(pcb, p, 0, pcb->snd_lbb + pos, optflags);
		if (seg == NULL)	/* p already freed */
			goto memerr;
		if (queue == NULL)
			queue = seg;
		else
			tail->next = seg;
		tail = seg;
		pos += seglen;
	}

	/* Commit. */
	if (tailroom != NULL) {
		memcpy(rte_pktmbuf_mtod_offset(tailroom, u8_t *, tailroom->data_len), arg, fill);
		tailroom->data_len += fill;
		last_unsent->p->pkt_len += fill;
		last_unsent->len += fill;
	} else if (concat != NULL) {
		rte_pktmbuf_chain(last_unsent->p, concat);
		last_unsent->len += rte_pktmbuf_pkt_len(concat);
	}
	if (last_unsent == NULL)
		pcb->unsent = queue;
	else
		last_unsent->next = queue;
	if (tail != NULL)
		pcb->unsent_tail = tail;
	pcb->snd_lbb += len;
	pcb->snd_buf -= len;
	pcb->snd_queuelen = queuelen;
	DPIP_ASSERT("tcp_write: valid queue length", pcb->snd_queuelen == 0 ||
		    pcb->unacked != NULL || pcb->unsent != NULL);

	/* PSH on the last segment carrying this data */
	if (tail == NULL)
		tail = last_unsent;
	if (tail != NULL && (apiflags & TCP_WRITE_FLAG_MORE) == 0)
		TCPH_SET_FLAG(tail->tcphdr, TCP_PSH);
	return ERR_OK;

 memerr:
	tcp_set_flags(pcb, TF_NAGLEMEMERR);
	TCP_STATS_INC(tcp.memerr);
	if (concat != NULL)
		rte_pktmbuf_free(concat);
	if (queue != NULL)
		tcp_segs_free(queue);
	return ERR_MEM;
}

/**
 * Split segment on the head of the unsent queue.  If return is not
 * ERR_OK, existing head remains intact
 *
 * The split is accomplished by creating a new TCP segment and pbuf
 * which holds the remainder payload after the split.  The original
 * pbuf is trimmed to new length.  This allows splitting of read-only
 * pbufs
 *
 * @param pcb the tcp_pcb for which to split the unsent head
 * @param split the amount of payload to remain in the head
 */
err_t tcp_split_unsent_seg(struct tcp_pcb *pcb, u16_t split)
{
	struct tcp_seg *seg = NULL, *useg = NULL;
	struct rte_mbuf *p = NULL;
	u8_t optlen;
	u8_t optflags;
	u8_t split_flags;
	u8_t remainder_flags;
	u16_t remainder;
	u16_t offset;

	DPIP_ASSERT("tcp_split_unsent_seg: invalid pcb", pcb != NULL);

	useg = pcb->unsent;
	if (useg == NULL) {
		return ERR_MEM;
	}

	if (split == 0) {
		DPIP_ASSERT("Can't split segment into length 0", 0);
		return ERR_VAL;
	}

	if (useg->len <= split) {
		return ERR_OK;
	}

	DPIP_ASSERT("useg->len > 0", useg->len > 0);

	/* We should check that we don't exceed TCP_SND_QUEUELEN but we need
	 * to split this packet so we may actually exceed the max value by
	 * one!
	 */
	DPIP_DEBUGF(TCP_QLEN_DEBUG,
		    ("tcp_enqueue: split_unsent_seg: %u\n",
		     (unsigned int)pcb->snd_queuelen));

	optflags = useg->flags;
	optlen = DPIP_TCP_OPT_LENGTH(optflags);
	remainder = useg->len - split;

	/* Create new pbuf for the remainder of the split */
	p = pbuf_alloc(remainder + optlen);
	if (p == NULL) {
		DPIP_DEBUGF(TCP_OUTPUT_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
			    ("tcp_split_unsent_seg: could not allocate memory for pbuf remainder %u\n",
			     remainder));
		goto memerr;
	}

	/* Offset into the original pbuf is past TCP/IP headers, options, and split amount */
	offset = rte_pktmbuf_pkt_len(useg->p) - useg->len + split;
	/* Copy remainder into new pbuf, headers and options will not be filled out */
	if (pbuf_copy_partial
	    (useg->p, rte_pktmbuf_mtod(p, u8_t *) + optlen, remainder,
	     offset) != remainder) {
		DPIP_DEBUGF(TCP_OUTPUT_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
			    ("tcp_split_unsent_seg: could not copy pbuf remainder %u\n",
			     remainder));
		goto memerr;
	}

	/* Options are created when calling tcp_output() */

	/* Migrate flags from original segment */
	split_flags = TCPH_FLAGS(useg->tcphdr);
	remainder_flags = 0;	/* ACK added in tcp_output() */

	if (split_flags & TCP_PSH) {
		split_flags &= ~TCP_PSH;
		remainder_flags |= TCP_PSH;
	}
	if (split_flags & TCP_FIN) {
		split_flags &= ~TCP_FIN;
		remainder_flags |= TCP_FIN;
	}
	/* SYN should be left on split, RST should not be present with data */

	seg =
	    tcp_create_segment(pcb, p, remainder_flags,
			       rte_be_to_cpu_32(useg->tcphdr->sent_seq) + split,
			       optflags);
	if (seg == NULL) {
		p = NULL;	/* Freed by tcp_create_segment */
		DPIP_DEBUGF(TCP_OUTPUT_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
			    ("tcp_split_unsent_seg: could not create new TCP segment\n"));
		goto memerr;
	}
	/* sent when the whole was, if it was: a resend when it goes (Karn,
	   the counters), and tcp_write() must not merge into it */
	seg->xmit_us = useg->xmit_us;

	/* Remove this segment from the queue since trimming it may free pbufs */
	pcb->snd_queuelen -= useg->p->nb_segs;

	/* Trim the original pbuf into our split size.  At this point our remainder segment must be setup
	   successfully because we are modifying the original segment */
	pbuf_realloc(useg->p, rte_pktmbuf_pkt_len(useg->p) - remainder);

	useg->len -= remainder;
	/* not TCPH_SET_FLAG(), which only adds: PSH and FIN moved on */
	TCPH_FLAGS_SET(useg->tcphdr, split_flags);

	/* Add back to the queue with new trimmed pbuf */
	pcb->snd_queuelen += useg->p->nb_segs;

	/* Update number of segments on the queues. Note that length now may
	 * exceed TCP_SND_QUEUELEN! We don't have to touch pcb->snd_buf
	 * because the total amount of data is constant when packet is split */
	pcb->snd_queuelen += seg->p->nb_segs;

	/* Finally insert remainder into queue after split (which stays head) */
	seg->next = useg->next;
	useg->next = seg;

	return ERR_OK;
 memerr:
	TCP_STATS_INC(tcp.memerr);

	DPIP_ASSERT("seg == NULL", seg == NULL);
	if (p != NULL) {
		rte_pktmbuf_free(p);
	}

	return ERR_MEM;
}

/**
 * Called by tcp_close() to send a segment including FIN flag but not data.
 * This FIN may be added to an existing segment or a new, otherwise empty
 * segment is enqueued.
 *
 * @param pcb the tcp_pcb over which to send a segment
 * @return ERR_OK if sent, another err_t otherwise
 */
err_t tcp_send_fin(struct tcp_pcb *pcb)
{
	DPIP_ASSERT("tcp_send_fin: invalid pcb", pcb != NULL);

	/* first, try to add the fin to the last unsent segment */
	if (pcb->unsent != NULL) {
		struct tcp_seg *last_unsent = tcp_unsent_last(pcb);

		/* only onto data never sent, which ends where the FIN belongs
		   (see tcp_write) */
		if ((TCPH_FLAGS(last_unsent->tcphdr) &
		     (TCP_SYN | TCP_FIN | TCP_RST)) == 0 && last_unsent->xmit_us == 0) {
			/* no SYN/FIN/RST flag in the header, we can add the FIN flag */
			TCPH_SET_FLAG(last_unsent->tcphdr, TCP_FIN);
			tcp_set_flags(pcb, TF_FIN);
			return ERR_OK;
		}
	}
	/* no data, no length, flags, copy=1, no optdata */
	return tcp_enqueue_flags(pcb, TCP_FIN);
}

/**
 * Enqueue SYN or FIN for transmission.
 *
 * Called by @ref tcp_connect, tcp_listen_input, and @ref tcp_close
 * (via @ref tcp_send_fin)
 *
 * @param pcb Protocol control block for the TCP connection.
 * @param flags TCP header flags to set in the outgoing segment.
 */
err_t tcp_enqueue_flags(struct tcp_pcb *pcb, u8_t flags)
{
	struct rte_mbuf *p;
	struct tcp_seg *seg;
	u8_t optflags = 0;
	u8_t optlen = 0;

	DPIP_ASSERT
	    ("tcp_enqueue_flags: need either TCP_SYN or TCP_FIN in flags (programmer violates API)",
	     (flags & (TCP_SYN | TCP_FIN)) != 0);
	DPIP_ASSERT("tcp_enqueue_flags: invalid pcb", pcb != NULL);

	DPIP_DEBUGF(TCP_QLEN_DEBUG,
		    ("tcp_enqueue_flags: queuelen: %" U16_F "\n",
		     (u16_t) pcb->snd_queuelen));

	/* No need to check pcb->snd_queuelen if only SYN or FIN are allowed! */

	/* Get options for this segment. This is a special case since this is the
	   only place where a SYN can be sent. */
	if (flags & TCP_SYN) {
		optflags = TF_SEG_OPTS_MSS;
		if ((pcb->state != SYN_RCVD) || (pcb->flags & TF_WND_SCALE)) {
			/* In a <SYN,ACK> (sent in state SYN_RCVD), the window scale option may only
			   be sent if we received a window scale option from the remote host. */
			optflags |= TF_SEG_OPTS_WND_SCALE;
		}
		if ((pcb->state != SYN_RCVD) || (pcb->flags & TF_SACK)) {
			/* In a <SYN,ACK> (sent in state SYN_RCVD), the SACK_PERM option may only
			   be sent if we received a SACK_PERM option from the remote host. */
			optflags |= TF_SEG_OPTS_SACK_PERM;
		}
	}
	if ((pcb->flags & TF_TIMESTAMP)
	    || ((flags & TCP_SYN) && (pcb->state != SYN_RCVD))) {
		/* Make sure the timestamp option is only included in data segments if we
		   agreed about it with the remote host (and in active open SYN segments). */
		optflags |= TF_SEG_OPTS_TS;
	}
	optlen = DPIP_TCP_OPT_LENGTH(optflags);

	/* Allocate pbuf with room for TCP header + options */
	if ((p = pbuf_alloc(optlen)) == NULL) {
		tcp_set_flags(pcb, TF_NAGLEMEMERR);
		TCP_STATS_INC(tcp.memerr);
		return ERR_MEM;
	}
	DPIP_ASSERT("tcp_enqueue_flags: check that first pbuf can hold optlen",
		    (rte_pktmbuf_data_len(p) >= optlen));

	/* Allocate memory for tcp_seg, and fill in fields. */
	if ((seg =
	     tcp_create_segment(pcb, p, flags, pcb->snd_lbb,
				optflags)) == NULL) {
		tcp_set_flags(pcb, TF_NAGLEMEMERR);
		TCP_STATS_INC(tcp.memerr);
		return ERR_MEM;
	}
	DPIP_ASSERT("tcp_enqueue_flags: invalid segment length", seg->len == 0);

	DPIP_DEBUGF(TCP_OUTPUT_DEBUG | DPIP_DBG_TRACE,
		    ("tcp_enqueue_flags: queueing %" U32_F ":%" U32_F " (0x%"
		     X16_F ")\n", rte_be_to_cpu_32(seg->tcphdr->sent_seq),
		     rte_be_to_cpu_32(seg->tcphdr->sent_seq) + TCP_TCPLEN(seg),
		     (u16_t) flags));

	/* Now append seg to pcb->unsent queue */
	if (pcb->unsent == NULL)
		pcb->unsent = seg;
	else
		tcp_unsent_last(pcb)->next = seg;
	pcb->unsent_tail = seg;

	/* SYN and FIN bump the sequence number */
	pcb->snd_lbb++;
	if (flags & TCP_FIN) {
		tcp_set_flags(pcb, TF_FIN);
	}

	/* update number of segments on the queues */
	pcb->snd_queuelen += seg->p->nb_segs;
	DPIP_DEBUGF(TCP_QLEN_DEBUG,
		    ("tcp_enqueue_flags: %" S16_F " (after enqueued)\n",
		     pcb->snd_queuelen));
	if (pcb->snd_queuelen != 0) {
		DPIP_ASSERT("tcp_enqueue_flags: invalid queue length",
			    pcb->unacked != NULL || pcb->unsent != NULL);
	}

	return ERR_OK;
}

/* Build a timestamp option (12 bytes long) at the specified options pointer)
 *
 * @param pcb tcp_pcb
 * @param opts option pointer where to store the timestamp option
 */
static void tcp_build_timestamp_option(const struct tcp_pcb *pcb, u32_t *opts)
{
	DPIP_ASSERT("tcp_build_timestamp_option: invalid pcb", pcb != NULL);

	/* Pad with two NOP options to make everything nicely aligned */
	opts[0] = RTE_BE32(0x0101080A);
	opts[1] = rte_cpu_to_be_32(sys_now());
	opts[2] = rte_cpu_to_be_32(pcb->ts_recent);
}

/**
 * Calculates the number of SACK entries that should be generated.
 * It takes into account whether TF_SACK flag is set,
 * the number of SACK entries in tcp_pcb that are valid,
 * as well as the available options size.
 *
 * @param pcb tcp_pcb
 * @param optlen the length of other TCP options (in bytes)
 * @return the number of SACK ranges that can be used
 */
static u8_t tcp_get_num_sacks(const struct tcp_pcb *pcb, u8_t optlen)
{
	u8_t num_sacks = 0;

	DPIP_ASSERT("tcp_get_num_sacks: invalid pcb", pcb != NULL);

	if (pcb->flags & TF_SACK) {
		u8_t i;

		/* The first SACK takes up 12 bytes (it includes SACK header and two NOP options),
		   each additional one - 8 bytes. */
		optlen += 12;

		/* Max options size = 40, number of SACK array entries = DPIP_TCP_MAX_SACK_NUM */
		for (i = 0;
		     (i < DPIP_TCP_MAX_SACK_NUM)
		     && (optlen <= TCP_MAX_OPTION_BYTES)
		     && DPIP_TCP_SACK_VALID(pcb, i); ++i) {
			++num_sacks;
			optlen += 8;
		}
	}

	return num_sacks;
}

/** Build a SACK option (12 or more bytes long) at the specified options pointer)
 *
 * @param pcb tcp_pcb
 * @param opts option pointer where to store the SACK option
 * @param num_sacks the number of SACKs to store
 */
static void
tcp_build_sack_option(const struct tcp_pcb *pcb, u32_t *opts, u8_t num_sacks)
{
	u8_t i;

	DPIP_ASSERT("tcp_build_sack_option: invalid pcb", pcb != NULL);
	DPIP_ASSERT("tcp_build_sack_option: invalid opts", opts != NULL);

	/* Pad with two NOP options to make everything nicely aligned.
	   We add the length (of just the SACK option, not the NOPs in front of it),
	   which is 2B of header, plus 8B for each SACK. */
	*(opts++) = RTE_BE32(0x01010500 + 2 + num_sacks * 8);

	for (i = 0; i < num_sacks; ++i) {
		*(opts++) = rte_cpu_to_be_32(pcb->rcv_sacks[i].left);
		*(opts++) = rte_cpu_to_be_32(pcb->rcv_sacks[i].right);
	}
}

/** Build a window scale option (3 bytes long) at the specified options pointer)
 *
 * @param opts option pointer where to store the window scale option
 */
static void tcp_build_wnd_scale_option(u32_t *opts)
{
	DPIP_ASSERT("tcp_build_wnd_scale_option: invalid opts", opts != NULL);

	/* Pad with one NOP option to make everything nicely aligned */
	opts[0] = RTE_BE32(0x01030300 | TCP_RCV_SCALE);
}

/* The rate segments may leave at: the algorithm's, under the
   application's cap.  0: unpaced. */
uint64_t tcp_pace_rate(const struct tcp_pcb *pcb)
{
	uint64_t r = pcb->pacing_rate;

	if (pcb->max_pacing_rate != 0 && (r == 0 || r > pcb->max_pacing_rate))
		r = pcb->max_pacing_rate;
	return r;
}

/* What may leave back to back: about 1 ms at the rate, at least two
   segments, at most 64 KB (Linux's quantum). */
u32_t tcp_pace_quantum(const struct tcp_pcb *pcb, uint64_t rate)
{
	return (u32_t)RTE_MIN(RTE_MAX(rate / 1000, 2ULL * pcb->mss), 65536ULL);
}

/* A rate can change before the gap it booked has passed, and nothing
   recomputes one: no segment books more than this, nor does a quantum
   (Linux's fq clamps a packet's delay to a second likewise).  One segment
   a second is the least a paced connection sends. */
#define TCP_PACE_MAX_GAP_US US_PER_S

/* len bytes left at rate: the next segment may leave that much later.
   Whole microseconds would not do -- 11.58 us booked as 11 is 5% over the
   rate (a segment at 1 Gb/s), and less than one books nothing -- so the
   fraction is carried. */
static void tcp_pace_book(struct tcp_pcb *pcb, u16_t len, uint64_t rate, uint64_t now)
{
	/* below one microsecond at this rate, should the rate have fallen */
	uint64_t num = (uint64_t)RTE_MAX(len, (u16_t)1) * US_PER_S +
		       RTE_MIN(pcb->next_send_frac, rate - 1);
	uint64_t gap = num / rate;

	pcb->next_send_frac = num % rate;
	if (gap > TCP_PACE_MAX_GAP_US) {
		gap = TCP_PACE_MAX_GAP_US;
		pcb->next_send_frac = 0;
	}
	pcb->next_send_us = RTE_MAX(pcb->next_send_us, now) + gap;
}

static void tcp_pace_timer_fired(void *arg)
{
	struct tcp_pcb *pcb = arg;

	if (tcp_sending_state(pcb))
		tcp_output(pcb);
}

void tcp_pace_timer_init(struct tcp_pcb *pcb)
{
	dpip_timer_init(&pcb->pace_timer, tcp_pace_timer_fired, pcb);
}

/* Bytes in flight as congestion control counts them (RFC 6675 "pipe"):
   sent, not acknowledged, not SACKed.  Segments judged lost are back in
   unsent until resent, so they do not count either. */
u32_t tcp_pipe(const struct tcp_pcb *pcb)
{
#ifdef DPIP_DEBUG_INVARIANTS
	const struct tcp_seg *seg, *utail = NULL, *stail = NULL;
	u32_t all = 0, sacked = 0, n = 0, rexmit = 0;

	for (seg = pcb->unacked; seg != NULL; seg = seg->next) {
		all += seg->len;
		if (seg->flags & TF_SEG_SACKED) {
			sacked += seg->len;
			n++;
		}
		if (seg->flags & TF_SEG_REXMIT)
			rexmit++;
		if (seg == pcb->unacked_tail)
			utail = seg;
	}
	for (seg = pcb->unsent; seg != NULL; seg = seg->next)
		if (seg == pcb->unsent_tail)
			stail = seg;
	DPIP_ASSERT("tcp_pipe: unacked_bytes", all == pcb->unacked_bytes);
	DPIP_ASSERT("tcp_pipe: sacked_bytes", sacked == pcb->sacked_bytes);
	DPIP_ASSERT("tcp_pipe: sacked_segs", n == pcb->sacked_segs);
	DPIP_ASSERT("tcp_pipe: rexmit_segs", rexmit == pcb->rexmit_segs);
	DPIP_ASSERT("tcp_pipe: unacked_tail", utail == pcb->unacked_tail &&
		    (utail == NULL || utail->next == NULL));
	DPIP_ASSERT("tcp_pipe: unsent_tail", stail == pcb->unsent_tail);
#endif
	return pcb->unacked_bytes - pcb->sacked_bytes;
}

/* Whether seg may go now, with pipe bytes in flight: the peer's window
   bounds it by sequence, the congestion window by what is in flight -- a
   sequence check would count data the peer has SACKed.  The hole at the
   cumulative ACK is resent whatever the congestion window says: that is
   what recovery is for (RFC 5681 3.2, RFC 6675 5). */
static int tcp_seg_fits(const struct tcp_pcb *pcb, const struct tcp_seg *seg,
			u32_t pipe)
{
	u32_t seq = rte_be_to_cpu_32(seg->tcphdr->sent_seq);

	if (seq - pcb->lastack + seg->len > pcb->snd_wnd)
		return 0;
	if (seq == pcb->lastack && seg->xmit_us != 0)
		return 1;
	return pipe + seg->len <= pcb->cwnd;
}

/**
 * @ingroup tcp_raw
 * Find out what we can send and send it
 *
 * @param pcb Protocol control block for the TCP connection to send data
 * @return ERR_OK if data has been sent or nothing to send
 *         another err_t on error
 */
err_t tcp_output(struct tcp_pcb *pcb)
{
	struct tcp_seg *seg, *useg = NULL;
	u32_t pipe = UINT32_MAX, nxt = pcb->snd_nxt;
	uint64_t rate = tcp_pace_rate(pcb), quantum_us;
	err_t err;
	struct netif *netif;

	DPIP_ASSERT("tcp_output: invalid pcb", pcb != NULL);

	seg = pcb->unsent;

	if (seg == NULL) {
		DPIP_DEBUGF(TCP_OUTPUT_DEBUG,
			    ("tcp_output: nothing to send pcb=%p, unsent(%p)\n",
			     pcb, (void *)pcb->unsent));

		/* nothing to send: shortcut out of here */
		goto output_done;
	}

	netif = tcp_route(pcb, &pcb->local_ip, &pcb->remote_ip);
	if (netif == NULL) {
		return ERR_RTE;
	}

	/* Handle the current segment not fitting within the window */
	pipe = tcp_pipe(pcb);
	if (!tcp_seg_fits(pcb, seg, pipe)) {
		/* We need to start the persistent timer when the next unsent segment does not fit
		 * within the remaining (could be 0) send window and RTO timer is not running (we
		 * have no in-flight data). If window is still too small after persist timer fires,
		 * then we split the segment. We don't consider the congestion window since a cwnd
		 * smaller than 1 SMSS implies in-flight data
		 */
		if (rte_be_to_cpu_32(seg->tcphdr->sent_seq) - pcb->lastack + seg->len >
		    pcb->snd_wnd && pcb->unacked == NULL
		    && pcb->persist_backoff == 0) {
			pcb->persist_cnt = 0;
			pcb->persist_backoff = 1;
			pcb->persist_probe = 0;
		}
		goto output_done;
	}
	/* Stop persist timer, above conditions are not active */
	pcb->persist_backoff = 0;

	quantum_us = rate != 0 ?
		     RTE_MIN((uint64_t)tcp_pace_quantum(pcb, rate) * US_PER_S / rate,
			     (uint64_t)TCP_PACE_MAX_GAP_US) : 0;
	/* data available and window allows it to be sent? */
	while (seg != NULL && tcp_seg_fits(pcb, seg, pipe)) {
		uint64_t now = 0;

		/* paced: a quantum may go at once, the rest on the timer */
		if (rate != 0) {
			now = sys_now_us();
			if (pcb->next_send_us > now + quantum_us) {
				/* every ACK that finds data held comes by
				   here: the timer moves only with the deadline */
				if (pcb->pace_armed_us != pcb->next_send_us ||
				    !dpip_timer_pending(&pcb->pace_timer)) {
					dpip_timer_arm_us(&pcb->pace_timer,
							  pcb->next_send_us - now);
					pcb->pace_armed_us = pcb->next_send_us;
				}
				break;
			}
		}
		DPIP_ASSERT("RST not expected here!",
			    (TCPH_FLAGS(seg->tcphdr) & TCP_RST) == 0);
		/* Stop sending if the nagle algorithm would prevent it
		 * Don't stop:
		 * - if tcp_write had a memory error before (prevent delayed ACK timeout) or
		 * - if FIN was already enqueued for this PCB (SYN is always alone in a segment -
		 *   either seg->next != NULL or pcb->unacked == NULL;
		 *   RST is no sent using tcp_write/tcp_output.
		 * - for a retransmission: after an RTO a small segment can be here
		 *   alone with SACKed ones left on unacked
		 */
		if (seg->xmit_us == 0 && (tcp_do_output_nagle(pcb) == 0) &&
		    ((pcb->flags & (TF_NAGLEMEMERR | TF_FIN)) == 0)) {
			break;
		}
		if (pcb->state != SYN_SENT) {
			TCPH_SET_FLAG(seg->tcphdr, TCP_ACK);
		}

		err = tcp_output_segment(seg, pcb, netif);
		if (err != ERR_OK) {
			/* segment could not be sent, for whatever reason */
			tcp_set_flags(pcb, TF_NAGLEMEMERR);
			return err;
		}
		pcb->unsent = seg->next;
		tcp_unsent_out(pcb, seg);
		pipe += seg->len;
		if (rate != 0)
			tcp_pace_book(pcb, seg->len, rate, now);
		if (pcb->state != SYN_SENT) {
			tcp_clear_flags(pcb, TF_ACK_DELAY | TF_ACK_NOW);
		}
		/* put segment on unacknowledged list if length > 0 */
		if (TCP_TCPLEN(seg) > 0) {
			seg->next = NULL;
			tcp_unacked_in(pcb, seg);
			if (pcb->unacked == NULL) {
				pcb->unacked = useg = seg;
			} else {
				/* the tail: a walk only where nothing remembers it */
				if (useg == NULL) {
					useg = pcb->unacked_tail != NULL ?
					       pcb->unacked_tail : pcb->unacked;
					while (useg->next != NULL)
						useg = useg->next;
				}
				/* a retransmission goes before the tail */
				if (TCP_SEQ_LT(rte_be_to_cpu_32(seg->tcphdr->sent_seq),
					       rte_be_to_cpu_32(useg->tcphdr->sent_seq))) {
					tcp_seg_insert(&pcb->unacked, seg);
				} else {
					useg->next = seg;
					useg = seg;
				}
			}
			pcb->unacked_tail = useg;
			/* do not queue empty segments on the unacked list */
		} else {
			tcp_seg_free(seg);
		}
		seg = pcb->unsent;
	}

 output_done:
	tcp_clear_flags(pcb, TF_NAGLEMEMERR);
	/* RFC 7661: the window grows only while it is used: full, or at least
	   half full in slow start, the last time there was data to send */
	if (pipe != UINT32_MAX)
		pcb->cwnd_limited = pipe + pcb->mss > pcb->cwnd ||
				    (pcb->cwnd < pcb->ssthresh && 2 * pipe >= pcb->cwnd);
	else if (pcb->unacked == NULL)
		pcb->cwnd_limited = 0;
	if (pcb->unsent == NULL)
		tcp_rate_check_app_limited(pcb, pipe != UINT32_MAX ? pipe :
					   pcb->unacked != NULL ? tcp_pipe(pcb) : 0);
	if (pcb->snd_nxt != nxt)
		tcp_tlp_schedule(pcb);	/* new data out: a tail to watch */
	/* no segment carried it: nothing queued, no window, Nagle or pacing */
	if (pcb->flags & TF_ACK_NOW)
		return tcp_send_empty_ack(pcb);
	return ERR_OK;
}

/** Check if a segment's pbufs are used by someone else than TCP.
 * This can happen on retransmission if the pbuf of this segment is still
 * referenced by the netif driver due to deferred transmission.
 * This is the case (only) when the driver took a reference
 * (rte_pktmbuf_refcnt_update()) and has not transmitted yet.
 *
 * @arg seg the tcp segment to check
 * @return 1 if ref != 1, 0 if ref == 1
 */
static int tcp_output_segment_busy(const struct tcp_seg *seg)
{
	DPIP_ASSERT("tcp_output_segment_busy: invalid seg", seg != NULL);

	for (struct rte_mbuf *m = seg->p; m != NULL; m = m->next) {
		if (rte_mbuf_refcnt_read(m) != 1) {
			return 1;
		}
	}
	return 0;
}

/**
 * Called by tcp_output() to actually send a TCP segment over IP.
 *
 * @param seg the tcp_seg to send
 * @param pcb the tcp_pcb for the TCP connection used to send the segment
 * @param netif the netif used to send the segment
 */
/* Back to the TCP header, from the segment's own record rather than from
   what the last transmission left in the head mbuf: the IP layer prepended
   into its headroom, and a driver may have moved its data pointer and
   lengths besides (the TAP PMD's checksum offload adjusts the mbuf it is
   handed, shared or not).  Only for a segment nobody else holds. */
static void tcp_seg_rewind(struct tcp_seg *seg)
{
	struct rte_mbuf *p = seg->p, *m;
	u32_t rest = 0;

	for (m = p->next; m != NULL; m = m->next)
		rest += rte_pktmbuf_data_len(m);
	p->data_off = (u16_t)((u8_t *)seg->tcphdr - (u8_t *)p->buf_addr);
	p->pkt_len = TCPH_HDRLEN_BYTES(seg->tcphdr) + seg->len;
	p->data_len = (u16_t)(p->pkt_len - rest);
}

/* A segment handed to the driver stays referenced until the NIC is done
   with it.  To retransmit it meanwhile, carry on from a private copy; the
   driver frees the old mbufs when it is done with them. */
static err_t tcp_seg_unshare(struct tcp_pcb *pcb, struct tcp_seg *seg)
{
	struct rte_mbuf *copy;
	u16_t hdr_off;

	if (!tcp_output_segment_busy(seg))
		return ERR_OK;
	hdr_off = (u16_t)((u8_t *)seg->tcphdr - rte_pktmbuf_mtod(seg->p, u8_t *));
	/* from the TCP header on: the frame's headers in front would misalign it */
	copy = rte_pktmbuf_copy(seg->p, dpip_pktmbuf_pool, hdr_off, UINT32_MAX);
	if (copy == NULL) {
		TCP_STATS_INC(tcp.memerr);
		return ERR_MEM;
	}
	pcb->snd_queuelen = (u16_t)(pcb->snd_queuelen - seg->p->nb_segs + copy->nb_segs);
	rte_pktmbuf_free(seg->p);
	seg->p = copy;
	seg->tcphdr = rte_pktmbuf_mtod(copy, struct tcp_hdr *);
	return ERR_OK;
}

/* The window field of a segment that is not a SYN.  It counts units of
   2^rcv_scale bytes: once rcv_nxt has moved by less than one, the edge it
   announces cannot stay where it was (RFC 7323 2.4).  It goes forward,
   rounded up, unless that announces bytes that would not be accepted:
   then back, by less than a unit, which takes nothing back, the window
   being accepted to its end whatever was last announced. */
static u16_t tcp_wnd_field(const struct tcp_pcb *pcb)
{
	u32_t wnd = (pcb->rcv_ann_wnd + (1U << pcb->rcv_scale) - 1) >> pcb->rcv_scale;

	if ((wnd << pcb->rcv_scale) > pcb->rcv_wnd)
		wnd = pcb->rcv_wnd >> pcb->rcv_scale;
	return TCPWND_MIN16(wnd);
}

static err_t
tcp_output_segment(struct tcp_seg *seg, struct tcp_pcb *pcb,
		   struct netif *netif)
{
	err_t err;
	u32_t *opts;
	u32_t snd_prv, snd_nxt;
	uint64_t now;

	DPIP_ASSERT("tcp_output_segment: invalid seg", seg != NULL);
	DPIP_ASSERT("tcp_output_segment: invalid pcb", pcb != NULL);
	DPIP_ASSERT("tcp_output_segment: invalid netif", netif != NULL);

	err = tcp_seg_unshare(pcb, seg);
	if (err != ERR_OK)
		return err;

	/* The TCP header has already been constructed, but the ackno and
	   wnd fields remain. */
	seg->tcphdr->recv_ack = rte_cpu_to_be_32(pcb->rcv_nxt);

	/* advertise our receive window size in this TCP segment */
	if (seg->flags & TF_SEG_OPTS_WND_SCALE) {
		/* The Window field in a SYN segment itself (the only type where we send
		   the window scale option) is never scaled. */
		seg->tcphdr->rx_win = rte_cpu_to_be_16(TCPWND_MIN16(pcb->rcv_ann_wnd));
		pcb->rcv_ann_right_edge = pcb->rcv_nxt + pcb->rcv_ann_wnd;
	} else {
		u16_t wnd = tcp_wnd_field(pcb);

		seg->tcphdr->rx_win = rte_cpu_to_be_16(wnd);
		pcb->rcv_ann_right_edge = pcb->rcv_nxt + ((u32_t)wnd << pcb->rcv_scale);
	}

	/* Add any requested options.  NB MSS option is only set on SYN
	   packets, so ignore it here */
	/* cast through void* to get rid of alignment warnings */
	opts = (u32_t *) (void *)(seg->tcphdr + 1);
	if (seg->flags & TF_SEG_OPTS_MSS) {
		u16_t mss;
		mss = tcp_eff_send_mss_netif(DPIP_TCP_MSS, netif, &pcb->remote_ip);
		*opts = TCP_BUILD_MSS_OPTION(mss);
		opts += 1;
	}
	pcb->ts_lastacksent = pcb->rcv_nxt;

	if (seg->flags & TF_SEG_OPTS_TS) {
		tcp_build_timestamp_option(pcb, opts);
		opts += 3;
	}
	if (seg->flags & TF_SEG_OPTS_WND_SCALE) {
		tcp_build_wnd_scale_option(opts);
		opts += 1;
	}
	if (seg->flags & TF_SEG_OPTS_SACK_PERM) {
		/* Pad with two NOP options to make everything nicely aligned
		 * NOTE: When we send both timestamp and SACK_PERM options,
		 * we could use the first two NOPs before the timestamp to store SACK_PERM option,
		 * but that would complicate the code.
		 */
		*(opts++) = RTE_BE32(0x01010402);
	}

	/* Set retransmission timer running if it is not currently enabled:
	   for a send that fails too, which it retries (tcp_slowtmr) */
	if (pcb->rtime < 0) {
		pcb->rtime = 0;
	}

	now = sys_now_us();
	DPIP_DEBUGF(TCP_OUTPUT_DEBUG,
		    ("tcp_output_segment: %" U32_F ":%" U32_F "\n",
		     rte_cpu_to_be_32(seg->tcphdr->sent_seq),
		     rte_cpu_to_be_32(seg->tcphdr->sent_seq) + seg->len));

	tcp_seg_rewind(seg);

	seg->tcphdr->cksum = 0;

	DPIP_ASSERT("options not filled",
		    (u8_t *) opts ==
		    ((u8_t *) (seg->tcphdr + 1)) +
		    DPIP_TCP_OPT_LENGTH(seg->flags));

	ip_tx_cksum_l4(netif, seg->p, IP_PROTO_TCP, TCPH_HDRLEN_BYTES(seg->tcphdr));
	IF__NETIF_CHECKSUM_ENABLED(netif, NETIF_CHECKSUM_GEN_TCP) {
		seg->tcphdr->cksum = ip_chksum_pseudo(seg->p, IP_PROTO_TCP,
						       rte_pktmbuf_pkt_len(seg->
									   p),
						       &pcb->local_ip,
						       &pcb->remote_ip);
	}

	TCP_STATS_INC(tcp.xmit);

	snd_prv = pcb->snd_nxt;
	snd_nxt = rte_be_to_cpu_32(seg->tcphdr->sent_seq) + TCP_TCPLEN(seg);
	if (TCP_SEQ_LT(pcb->snd_nxt, snd_nxt)) {
		pcb->snd_nxt = snd_nxt;
	}

	NETIF_SET_HINTS(netif, &(pcb->netif_hints));
	err = ip_output_if(seg->p, &pcb->local_ip, &pcb->remote_ip, pcb->ttl,
			   pcb->tos, IP_PROTO_TCP, netif);
	NETIF_RESET_HINTS(netif);

	if (err != ERR_OK) {
		pcb->snd_nxt = snd_prv;
		return err;
	}

	/* Sent, and only now recorded as such: after a send that failed, the
	   next would be a retransmission -- no RTT sample, counted as resent,
	   a D-SACK for it awaited by the undo. */
	if (pcb->flags & TF_INFR)
		pcb->prr_out += seg->len;
	/* the flight had drained (not to an RTO, which requeued it) */
	if (pcb->unacked == NULL && !(pcb->flags & TF_RTO) && pcb->cc->event != NULL)
		pcb->cc->event(pcb, TCP_CC_EVENT_TX_START);
	tcp_rate_sent(pcb, seg, now);
	/* a second send is a retransmission: no RTT sample from it (Karn) */
	if (seg->xmit_us != 0) {
		u32_t seq = rte_be_to_cpu_32(seg->tcphdr->sent_seq);

		if (pcb->undo_on && TCP_SEQ_GEQ(seq, pcb->undo_marker) &&
		    pcb->undo_retrans < UINT16_MAX) {
			if (pcb->undo_retrans++ == 0) {
				pcb->undo_lo = seq;
				pcb->undo_hi = seq + TCP_TCPLEN(seg);
			}
			if (TCP_SEQ_LT(seq, pcb->undo_lo))
				pcb->undo_lo = seq;
			if (TCP_SEQ_GT(seq + TCP_TCPLEN(seg), pcb->undo_hi))
				pcb->undo_hi = seq + TCP_TCPLEN(seg);
		}
		seg->flags |= TF_SEG_REXMIT;
		pcb->stats.retrans += seg->len;
		pcb->stats.segs_retrans++;
	} else {
		pcb->stats.sent += seg->len;
	}
	seg->xmit_us = now;
	return ERR_OK;
}

/**
 * Move what is lost (the whole flight without SACK, RACK's verdict with
 * it) to unsent.
 *
 * Called by tcp_slowtmr() and tcp_rexmit_rto().
 */
err_t tcp_rexmit_rto_prepare(struct tcp_pcb *pcb)
{
	struct tcp_seg *seg, *a, *u, **tail;

	DPIP_ASSERT("tcp_rexmit_rto_prepare: invalid pcb", pcb != NULL);

	if (pcb->unacked == NULL) {
		return ERR_VAL;
	}

	/* Move what is lost into the unsent queue, in sequence order (a
	   segment the driver still holds is copied when it is sent again):
	   without SACK the whole flight, with it what RACK says (SACKed data
	   stays, the rest stays in flight if sent recently).  A merge, not a
	   concatenation: a fast retransmission the window did not let out yet
	   waits in unsent below the rest of the flight, and behind it nothing
	   would go out. */
	a = tcp_rack_rto_lost(pcb);
	u = pcb->unsent;
	tail = &pcb->unsent;
	while (a != NULL || u != NULL) {
		if (u == NULL ||
		    (a != NULL &&
		     TCP_SEQ_LT(rte_be_to_cpu_32(a->tcphdr->sent_seq),
				rte_be_to_cpu_32(u->tcphdr->sent_seq)))) {
			*tail = a;
			a = a->next;
		} else {
			*tail = u;
			u = u->next;
		}
		seg = *tail;	/* the last one is the highest sent */
		tail = &seg->next;
	}
	*tail = NULL;

	/* Mark RTO in-progress.  A timeout ends fast recovery, and TF_RTO
	   holds off another on duplicate ACKs until rto_end is acknowledged
	   (RFC 6582 4). */
	tcp_set_flags(pcb, TF_RTO);
	pcb->stats.timeouts++;
	tcp_xmit_timer_stop(pcb);
	pcb->tlp_out = 0;	/* the RTO is the congestion response */
	tcp_clear_flags(pcb, TF_INFR);
	pcb->dupacks = 0;
	/* the RTO episode covers what was sent before it */
	pcb->rto_end = pcb->snd_nxt;

	return ERR_OK;
}

/**
 * Count the retransmission and send.
 *
 * Called by tcp_slowtmr() and tcp_rexmit_rto().
 */
void tcp_rexmit_rto_commit(struct tcp_pcb *pcb)
{
	DPIP_ASSERT("tcp_rexmit_rto_commit: invalid pcb", pcb != NULL);

	/* increment number of retransmissions */
	if (pcb->nrtx < 0xFF) {
		++pcb->nrtx;
	}
	/* Do the actual retransmission */
	tcp_output(pcb);
}

/**
 * Resend what is lost now, as on a retransmission timeout.
 *
 * Called by tcp_process() only, tcp_slowtmr() needs to do some things between
 * "prepare" and "commit".
 */
void tcp_rexmit_rto(struct tcp_pcb *pcb)
{
	DPIP_ASSERT("tcp_rexmit_rto: invalid pcb", pcb != NULL);

	if (tcp_rexmit_rto_prepare(pcb) == ERR_OK) {
		tcp_rexmit_rto_commit(pcb);
	}
}

/**
 * Requeue the first unacked segment for retransmission
 *
 * Called by tcp_receive() for fast retransmit.
 *
 * @param pcb the tcp_pcb for which to retransmit the first unacked segment
 */
err_t tcp_rexmit(struct tcp_pcb *pcb)
{
	struct tcp_seg *seg;

	DPIP_ASSERT("tcp_rexmit: invalid pcb", pcb != NULL);

	if (pcb->unacked == NULL) {
		return ERR_VAL;
	}

	seg = pcb->unacked;

	/* Move the first unacked segment to the unsent queue */
	/* Keep the unsent queue sorted. */
	pcb->unacked = seg->next;
	tcp_unacked_out(pcb, seg);
	tcp_seg_insert(&pcb->unsent, seg);

	if (pcb->nrtx < 0xFF) {
		++pcb->nrtx;
	}


	/* the caller (tcp_input, tcp_slowtmr) sends it with tcp_output() */
	return ERR_OK;
}

/* NewReno (RFC 6582 3.2 step 4): a partial ACK resends the first segment
   it leaves unacknowledged, once per recovery.  Not counted in nrtx: one
   loss episode may hold many holes.  1 if one was queued; tcp_output()
   sends it first.  Also the SYN, after an unacceptable ACK in SYN-SENT. */
int tcp_rexmit_partial(struct tcp_pcb *pcb)
{
	struct tcp_seg *seg = pcb->unacked;

	if (seg == NULL || (seg->flags & TF_SEG_RETX))
		return 0;
	pcb->unacked = seg->next;
	tcp_unacked_out(pcb, seg);
	tcp_seg_insert(&pcb->unsent, seg);
	seg->flags |= TF_SEG_RETX;
	return 1;
}

/**
 * Handle retransmission after three dupacks received
 *
 * @param pcb the tcp_pcb for which to retransmit the first unacked segment
 */
void tcp_rexmit_fast(struct tcp_pcb *pcb)
{
	DPIP_ASSERT("tcp_rexmit_fast: invalid pcb", pcb != NULL);

	if (pcb->unacked != NULL && !(pcb->flags & (TF_INFR | TF_RTO))) {
		/* This is fast retransmit. Retransmit the first unacked segment. */
		DPIP_DEBUGF(TCP_FR_DEBUG,
			    ("tcp_receive: dupacks %" U16_F " (%" U32_F
			     "), fast retransmit %" U32_F "\n",
			     (u16_t) pcb->dupacks, pcb->lastack,
			     rte_be_to_cpu_32(pcb->unacked->tcphdr->sent_seq)));
		struct tcp_seg *seg, *first = pcb->unacked;

		/* a new recovery: what earlier ones resent may be lost again */
		for (seg = first; seg != NULL; seg = seg->next)
			seg->flags &= ~TF_SEG_RETX;
		if (tcp_rexmit(pcb) == ERR_OK) {
			first->flags |= TF_SEG_RETX;	/* in unsent now, resent once */
			pcb->recover = pcb->snd_nxt;
			pcb->stats.recoveries++;
			tcp_cc_loss(pcb);
			/* the three segments the duplicate ACKs say have left */
			if (!tcp_cc_owns_cwnd(pcb))
				pcb->cwnd = pcb->ssthresh + 3 * pcb->mss;
			tcp_set_flags(pcb, TF_INFR);

			/* Reset the retransmission timer to prevent immediate rto retransmissions */
			pcb->rtime = 0;
		}
	}
}

static struct rte_mbuf *tcp_output_alloc_header_common(u32_t ackno,
						       u16_t optlen,
						       u16_t datalen,
						       u32_t seqno_be
						       /* already in network byte order */
						       ,
						       u16_t src_port,
						       u16_t dst_port,
						       u8_t flags, u16_t wnd)
{
	struct tcp_hdr *tcphdr;
	struct rte_mbuf *p;

	p = pbuf_alloc(TCP_HLEN + optlen + datalen);
	if (p != NULL) {
		DPIP_ASSERT("check that first pbuf can hold struct tcp_hdr",
			    (rte_pktmbuf_data_len(p) >= TCP_HLEN + optlen));
		tcphdr = rte_pktmbuf_mtod(p, struct tcp_hdr *);
		tcphdr->src_port = rte_cpu_to_be_16(src_port);
		tcphdr->dst_port = rte_cpu_to_be_16(dst_port);
		tcphdr->sent_seq = seqno_be;
		tcphdr->recv_ack = rte_cpu_to_be_32(ackno);
		TCPH_HDRLEN_FLAGS_SET(tcphdr, (5 + optlen / 4), flags);
		tcphdr->rx_win = rte_cpu_to_be_16(wnd);
		tcphdr->cksum = 0;
		tcphdr->tcp_urp = 0;
	}
	return p;
}

/** Allocate a pbuf and create a tcphdr at p->payload, used for output
 * functions other than the default tcp_output -> tcp_output_segment
 * (e.g. tcp_send_empty_ack, etc.)
 *
 * @param pcb tcp pcb for which to send a packet (used to initialize tcp_hdr)
 * @param optlen length of header-options
 * @param datalen length of tcp data to reserve in pbuf
 * @param seqno_be seqno in network byte order (big-endian)
 * @return pbuf with p->payload being the tcp_hdr
 */
static struct rte_mbuf *tcp_output_alloc_header(struct tcp_pcb *pcb,
						u16_t optlen, u16_t datalen,
						u32_t seqno_be
						/* already in network byte order */
						)
{
	struct rte_mbuf *p;
	u16_t wnd;

	DPIP_ASSERT("tcp_output_alloc_header: invalid pcb", pcb != NULL);

	wnd = tcp_wnd_field(pcb);
	p = tcp_output_alloc_header_common(pcb->rcv_nxt, optlen, datalen,
					   seqno_be, pcb->local_port,
					   pcb->remote_port, TCP_ACK, wnd);
	if (p != NULL) {
		/* If we're sending a packet, update the announced right window edge */
		pcb->rcv_ann_right_edge = pcb->rcv_nxt + ((u32_t)wnd << pcb->rcv_scale);
	}
	return p;
}

/* Fill in options for control segments */
static void
tcp_output_fill_options(const struct tcp_pcb *pcb, struct rte_mbuf *p,
			u8_t optflags, u8_t num_sacks)
{
	struct tcp_hdr *tcphdr;
	u32_t *opts;
	u16_t sacks_len = 0;

	DPIP_ASSERT("tcp_output_fill_options: invalid pbuf", p != NULL);

	tcphdr = rte_pktmbuf_mtod(p, struct tcp_hdr *);
	opts = (u32_t *) (void *)(tcphdr + 1);

	/* NB. MSS and window scale options are only sent on SYNs, so ignore them here */

	if (optflags & TF_SEG_OPTS_TS) {
		tcp_build_timestamp_option(pcb, opts);
		opts += 3;
	}

	if (num_sacks > 0) {
		tcp_build_sack_option(pcb, opts, num_sacks);
		/* 1 word for SACKs header (including 2xNOP), and 2 words for each SACK */
		sacks_len = 1 + num_sacks * 2;
		opts += sacks_len;
	}

	DPIP_ASSERT("options not filled",
		    (u8_t *) opts ==
		    ((u8_t *) (tcphdr + 1)) + sacks_len * 4 +
		    DPIP_TCP_OPT_LENGTH(optflags));
}

/** Output a control segment pbuf to IP.
 *
 * Called from tcp_rst, tcp_send_empty_ack, tcp_keepalive and tcp_zero_window_probe,
 * this function combines selecting a netif for transmission, generating the tcp
 * header checksum and calling ip_output_if while handling netif hints and stats.
 */
static err_t
tcp_output_control_segment(const struct tcp_pcb *pcb, struct rte_mbuf *p,
			   const ip_addr_t *src, const ip_addr_t *dst)
{
	struct netif *netif;

	DPIP_ASSERT("tcp_output_control_segment: invalid pbuf", p != NULL);

	netif = tcp_route(pcb, src, dst);
	if (netif == NULL) {
		rte_pktmbuf_free(p);
		return ERR_RTE;
	}
	return tcp_output_control_segment_netif(pcb, p, src, dst, netif);
}

/** Output a control segment pbuf to IP.
 *
 * Called instead of tcp_output_control_segment when we don't have a pcb but we
 * do know the interface to send to.
 */
static err_t
tcp_output_control_segment_netif(const struct tcp_pcb *pcb, struct rte_mbuf *p,
				 const ip_addr_t *src, const ip_addr_t *dst,
				 struct netif *netif)
{
	err_t err;
	u8_t ttl, tos;

	DPIP_ASSERT("tcp_output_control_segment_netif: no netif given",
		    netif != NULL);

	ip_tx_cksum_l4(netif, p, IP_PROTO_TCP,
		       TCPH_HDRLEN_BYTES(rte_pktmbuf_mtod(p, struct tcp_hdr *)));
	IF__NETIF_CHECKSUM_ENABLED(netif, NETIF_CHECKSUM_GEN_TCP) {
		struct tcp_hdr *tcphdr = rte_pktmbuf_mtod(p, struct tcp_hdr *);
		tcphdr->cksum =
		    ip_chksum_pseudo(p, IP_PROTO_TCP, rte_pktmbuf_pkt_len(p),
				     src, dst);
	}
	if (pcb != NULL) {
		NETIF_SET_HINTS(netif,
				DPIP_CONST_CAST(struct netif_hint *,
						&(pcb->netif_hints)));
		ttl = pcb->ttl;
		tos = pcb->tos;
	} else {
		/* Send output with hardcoded TTL/HL since we have no access to the pcb */
		ttl = IP_DEFAULT_TTL;
		tos = 0;
	}
	TCP_STATS_INC(tcp.xmit);
	err = ip_output_if(p, src, dst, ttl, tos, IP_PROTO_TCP, netif);
	NETIF_RESET_HINTS(netif);

	rte_pktmbuf_free(p);
	return err;
}

/* RFC 9293 3.10.7.1: a reset answering a segment that carried ACK is
   <SEQ=SEG.ACK><RST> (seqno as passed, no ACK); answering one without,
   <SEQ=0><ACK=SEG.SEQ+SEG.LEN><RST,ACK>.  in_flags 0 resets our own
   connection: <SEQ=SND.NXT><ACK=RCV.NXT><RST,ACK>. */
static struct rte_mbuf *tcp_rst_common(u32_t seqno, u32_t ackno,
				       u16_t local_port, u16_t remote_port,
				       u8_t in_flags)
{
	struct rte_mbuf *p;
	u16_t wnd;
	u8_t flags = TCP_RST | TCP_ACK;

	if (in_flags & TCP_ACK)
		flags = TCP_RST;
	else if (in_flags != 0)
		seqno = 0;

	wnd = TCPWND_MIN16(TCP_WND >> TCP_RCV_SCALE);	/* host order */

	p = tcp_output_alloc_header_common(ackno, 0, 0, rte_cpu_to_be_32(seqno),
					   local_port, remote_port, flags, wnd);
	if (p == NULL) {
		DPIP_DEBUGF(TCP_DEBUG,
			    ("tcp_rst: could not allocate memory for pbuf\n"));
		return NULL;
	}

	DPIP_DEBUGF(TCP_RST_DEBUG,
		    ("tcp_rst: seqno %" U32_F " ackno %" U32_F ".\n", seqno,
		     ackno));
	return p;
}

/**
 * Send a TCP RESET packet (empty segment with RST flag set) to abort a
 * connection.
 *
 * Called by tcp_abort() (to abort a local connection), tcp_timewait_input()
 * (if a SYN is received) and tcp_process() (received segment in the wrong state).
 *
 * Since a RST segment is in most cases not sent for an active connection,
 * tcp_rst() has a number of arguments that are taken from a tcp_pcb for
 * most other segment output functions.
 *
 * @param pcb TCP pcb (may be NULL if no pcb is available)
 * @param seqno the sequence number to use for the outgoing segment
 * @param ackno the acknowledge number to use for the outgoing segment
 * @param local_ip the local IP address to send the segment from
 * @param remote_ip the remote IP address to send the segment to
 * @param local_port the local TCP port to send the segment from
 * @param remote_port the remote TCP port to send the segment to
 */
void
tcp_rst(const struct tcp_pcb *pcb, u32_t seqno, u32_t ackno,
	const ip_addr_t *local_ip, const ip_addr_t *remote_ip,
	u16_t local_port, u16_t remote_port, u8_t in_flags)
{
	struct rte_mbuf *p;

	p = tcp_rst_common(seqno, ackno, local_port, remote_port, in_flags);
	if (p != NULL) {
		tcp_output_control_segment(pcb, p, local_ip, remote_ip);
	}
}

/**
 * Send a TCP RESET packet (empty segment with RST flag set) to show that there
 * is no matching local connection for a received segment.
 *
 * Called by tcp_input() (if no matching local pcb was found) and
 * tcp_listen_input() (if incoming segment has ACK flag set).
 *
 * Since a RST segment is in most cases not sent for an active connection,
 * tcp_rst() has a number of arguments that are taken from a tcp_pcb for
 * most other segment output functions.
 *
 * @param netif the netif on which to send the RST (since we have no pcb)
 * @param seqno the sequence number to use for the outgoing segment
 * @param ackno the acknowledge number to use for the outgoing segment
 * @param local_ip the local IP address to send the segment from
 * @param remote_ip the remote IP address to send the segment to
 * @param local_port the local TCP port to send the segment from
 * @param remote_port the remote TCP port to send the segment to
 */
void
tcp_rst_netif(struct netif *netif, u32_t seqno, u32_t ackno,
	      const ip_addr_t *local_ip, const ip_addr_t *remote_ip,
	      u16_t local_port, u16_t remote_port, u8_t in_flags)
{
	if (netif) {
		struct rte_mbuf *p =
		    tcp_rst_common(seqno, ackno, local_port, remote_port,
				   in_flags);
		if (p != NULL) {
			tcp_output_control_segment_netif(NULL, p, local_ip,
							 remote_ip, netif);
		}
	} else {
		DPIP_DEBUGF(TCP_OUTPUT_DEBUG,
			    ("tcp_rst_netif: no netif given\n"));
	}
}

/* Sequence number for a segment carrying no data.  snd_nxt may lie past
   the peer's window edge after a retransmission was split to fit a window
   that shrank in flight; the peer (RFC 793, and Linux strictly so when its
   window is zero) discards a segment that starts beyond the window, so
   clamp to the right edge like Linux's tcp_acceptable_seq(). */
static u32_t tcp_empty_seqno(const struct tcp_pcb *pcb)
{
	u32_t wnd_end = pcb->lastack + pcb->snd_wnd;

	return TCP_SEQ_GT(pcb->snd_nxt, wnd_end) ? wnd_end : pcb->snd_nxt;
}

/**
 * Send an ACK without data.
 *
 * @param pcb Protocol control block for the TCP connection to send the ACK
 */
err_t tcp_send_empty_ack(struct tcp_pcb *pcb)
{
	err_t err;
	struct rte_mbuf *p;
	u8_t optlen, optflags = 0;
	u8_t num_sacks = 0;

	DPIP_ASSERT("tcp_send_empty_ack: invalid pcb", pcb != NULL);

	if (pcb->flags & TF_TIMESTAMP) {
		optflags = TF_SEG_OPTS_TS;
	}
	optlen = DPIP_TCP_OPT_LENGTH(optflags);

	/* For now, SACKs are only sent with empty ACKs */
	if ((num_sacks = tcp_get_num_sacks(pcb, optlen)) > 0) {
		optlen += 4 + num_sacks * 8;	/* 4 bytes for header (including 2*NOP), plus 8B for each SACK */
	}

	p = tcp_output_alloc_header(pcb, optlen, 0, rte_cpu_to_be_32(tcp_empty_seqno(pcb)));
	if (p == NULL) {
		/* let tcp_fasttmr retry sending this ACK */
		tcp_set_flags(pcb, TF_ACK_DELAY | TF_ACK_NOW);
		DPIP_DEBUGF(TCP_OUTPUT_DEBUG,
			    ("tcp_output: (ACK) could not allocate pbuf\n"));
		return ERR_BUF;
	}
	tcp_output_fill_options(pcb, p, optflags, num_sacks);

	pcb->ts_lastacksent = pcb->rcv_nxt;

	DPIP_DEBUGF(TCP_OUTPUT_DEBUG,
		    ("tcp_output: sending ACK for %" U32_F "\n", pcb->rcv_nxt));
	err =
	    tcp_output_control_segment(pcb, p, &pcb->local_ip, &pcb->remote_ip);
	if (err != ERR_OK) {
		/* let tcp_fasttmr retry sending this ACK */
		tcp_set_flags(pcb, TF_ACK_DELAY | TF_ACK_NOW);
	} else {
		/* remove ACK flags from the PCB, as we sent an empty ACK now */
		tcp_clear_flags(pcb, TF_ACK_DELAY | TF_ACK_NOW);
	}

	return err;
}

/**
 * Send keepalive packets to keep a connection active although
 * no data is sent over it.
 *
 * Called by tcp_slowtmr()
 *
 * @param pcb the tcp_pcb for which to send a keepalive packet
 */
err_t tcp_keepalive(struct tcp_pcb *pcb)
{
	err_t err;
	struct rte_mbuf *p;
	u8_t optflags = (pcb->flags & TF_TIMESTAMP) ? TF_SEG_OPTS_TS : 0;
	u8_t optlen = DPIP_TCP_OPT_LENGTH(optflags);

	DPIP_ASSERT("tcp_keepalive: invalid pcb", pcb != NULL);

	DPIP_DEBUGF(TCP_DEBUG,
		    ("tcp_keepalive: sending KEEPALIVE probe to %s: tcp_ticks %" U32_F
		     " pcb->tmr %" U32_F " pcb->keep_cnt_sent %" U16_F "\n",
		     ipaddr_ntoa(&pcb->remote_ip), tcp_ticks, pcb->tmr,
		     (u16_t) pcb->keep_cnt_sent));

	p = tcp_output_alloc_header(pcb, optlen, 0,
				    rte_cpu_to_be_32(pcb->snd_nxt - 1));
	if (p == NULL) {
		DPIP_DEBUGF(TCP_DEBUG,
			    ("tcp_keepalive: could not allocate memory for pbuf\n"));
		return ERR_MEM;
	}
	tcp_output_fill_options(pcb, p, optflags, 0);
	err =
	    tcp_output_control_segment(pcb, p, &pcb->local_ip, &pcb->remote_ip);

	DPIP_DEBUGF(TCP_DEBUG,
		    ("tcp_keepalive: seqno %" U32_F " ackno %" U32_F
		     " err %d.\n", pcb->snd_nxt - 1, pcb->rcv_nxt, (int)err));
	return err;
}

/**
 * Send persist timer zero-window probes to keep a connection active
 * when a window update is lost.
 *
 * Called by tcp_slowtmr()
 *
 * @param pcb the tcp_pcb for which to send a zero-window probe packet
 */
err_t tcp_zero_window_probe(struct tcp_pcb *pcb)
{
	err_t err;
	struct rte_mbuf *p;
	struct tcp_hdr *tcphdr;
	struct tcp_seg *seg;
	u16_t len;
	u8_t is_fin;
	u32_t snd_nxt;
	u8_t optflags = (pcb->flags & TF_TIMESTAMP) ? TF_SEG_OPTS_TS : 0;
	u8_t optlen = DPIP_TCP_OPT_LENGTH(optflags);

	DPIP_ASSERT("tcp_zero_window_probe: invalid pcb", pcb != NULL);

	DPIP_DEBUGF(TCP_DEBUG,
		    ("tcp_zero_window_probe: sending ZERO WINDOW probe to %s: tcp_ticks %"
		     U32_F " pcb->tmr %" U32_F " pcb->persist_probe %" U16_F "\n",
		     ipaddr_ntoa(&pcb->remote_ip), tcp_ticks, pcb->tmr,
		     (u16_t) pcb->persist_probe));

	/* Only consider unsent, persist timer should be off when there is data in-flight */
	seg = pcb->unsent;
	if (seg == NULL) {
		/* Not expected, persist timer should be off when the send buffer is empty */
		return ERR_OK;
	}

	/* increment probe count. NOTE: we record probe even if it fails
	   to actually transmit due to an error. This ensures memory exhaustion/
	   routing problem doesn't leave a zero-window pcb as an indefinite zombie.
	   RTO mechanism has similar behavior, see pcb->nrtx */
	if (pcb->persist_probe < 0xFF) {
		++pcb->persist_probe;
	}

	is_fin = ((TCPH_FLAGS(seg->tcphdr) & TCP_FIN) != 0) && (seg->len == 0);
	/* we want to send one seqno: either FIN or data */
	len = is_fin ? 0 : 1;

	p = tcp_output_alloc_header(pcb, optlen, len, seg->tcphdr->sent_seq);
	if (p == NULL) {
		DPIP_DEBUGF(TCP_DEBUG,
			    ("tcp_zero_window_probe: no memory for pbuf\n"));
		return ERR_MEM;
	}
	tcphdr = rte_pktmbuf_mtod(p, struct tcp_hdr *);

	if (is_fin) {
		/* FIN segment, no data */
		TCPH_FLAGS_SET(tcphdr, TCP_ACK | TCP_FIN);
	} else {
		/* Data segment, copy in one byte from the head of the unsent queue */
		char *d = (rte_pktmbuf_mtod(p, char *) + TCP_HLEN + optlen);
		pbuf_copy_partial(seg->p, d, 1,
				  rte_pktmbuf_pkt_len(seg->p) - seg->len);
	}

	/* The byte may be acknowledged without the window being opened. */
	snd_nxt = rte_be_to_cpu_32(seg->tcphdr->sent_seq) + 1;
	if (TCP_SEQ_LT(pcb->snd_nxt, snd_nxt)) {
		pcb->snd_nxt = snd_nxt;
	}
	tcp_output_fill_options(pcb, p, optflags, 0);

	err =
	    tcp_output_control_segment(pcb, p, &pcb->local_ip, &pcb->remote_ip);

	DPIP_DEBUGF(TCP_DEBUG, ("tcp_zero_window_probe: seqno %" U32_F
				" ackno %" U32_F " err %d.\n",
				pcb->snd_nxt - 1, pcb->rcv_nxt, (int)err));
	return err;
}
