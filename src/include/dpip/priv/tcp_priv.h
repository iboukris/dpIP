/**
 * @file
 * TCP internal implementations (do not use in application code)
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
#ifndef DPIP_HDR_TCP_PRIV_H
#define DPIP_HDR_TCP_PRIV_H

#include <sys/queue.h>

#include "dpip/opt.h"

#include "dpip/tcp.h"
#include "dpip/pbuf.h"
#include "dpip/ip.h"
#include "dpip/icmp.h"
#include "dpip/err.h"
#include "dpip/ip6.h"
#include "dpip/ip6_addr.h"
#include "dpip/prot/tcp.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Functions for interfacing with TCP: */

/* Lower layer interface to TCP: */
void tcp_init(void);
void tcp_fini(void);	/* aborts every connection, frees every pcb */
void tcp_tmr(void);		/* run by timeouts.c every TCP_TMR_INTERVAL */
void tcp_slowtmr(void);
void tcp_fasttmr(void);

/* Only used by IP to pass a TCP segment to TCP: */
void tcp_input(struct rte_mbuf *p, struct netif *inp,
	       struct ip_data *ip_data_p);
/* Used within the TCP code only: */
/* Send MSS until the peer's option says otherwise (RFC 9293 MUST-15). */
#define INITIAL_MSS      536
#define INITIAL_MSS_V6   1220
#define tcp_initial_mss(remote) (IP_IS_V6(remote) ? INITIAL_MSS_V6 : INITIAL_MSS)

/* Free the oldest half-open connection (not 'except') to make room; 1 if one was. */
int tcp_recycle_half_open(const struct tcp_pcb *except);
/* Connections in SYN_RCVD, kept for TCP_SYN_RCVD_MAX. */
extern __thread unsigned tcp_half_open;
/* A pcb enters / leaves SYN_RCVD on the active list. */
void tcp_half_open_add(struct tcp_pcb *pcb);
void tcp_half_open_del(struct tcp_pcb *pcb);
void tcp_free(struct tcp_pcb *pcb);
void tcp_abandon(struct tcp_pcb *pcb, int reset);
err_t tcp_send_empty_ack(struct tcp_pcb *pcb);
err_t tcp_rexmit(struct tcp_pcb *pcb);
void tcp_rtt_sample(struct tcp_pcb *pcb, u32_t rtt_us);
s16_t tcp_rto_ticks(const struct tcp_pcb *pcb);
u32_t tcp_minwin_get(const struct tcp_minwin *m);
int tcp_rexmit_partial(struct tcp_pcb *pcb);
u32_t tcp_pipe(const struct tcp_pcb *pcb);

/* congestion control, tcp_cc.c */
struct tcp_cc_ack;
void tcp_cc_init(struct tcp_pcb *pcb, const struct tcp_cc_ops *ops);
void tcp_cc_default_reset(void);
void tcp_cc_loss(struct tcp_pcb *pcb);
void tcp_cc_rto(struct tcp_pcb *pcb, int first);
void tcp_cc_recovery_end(struct tcp_pcb *pcb);
void tcp_cc_ack(struct tcp_pcb *pcb, struct tcp_cc_ack *ack, int safe);
void tcp_cc_enter_recovery(struct tcp_pcb *pcb);
void tcp_cc_dsack(struct tcp_pcb *pcb, u32_t dsack_right, u32_t prior_lastack);
void tcp_cc_episode_end(struct tcp_pcb *pcb);
#define tcp_cc_owns_cwnd(pcb) ((pcb)->cc->cong_control != NULL)
/* delivery-rate sampling, tcp_rate.c */
struct tcp_rate_sample;
void tcp_rate_sent(struct tcp_pcb *pcb, struct tcp_seg *seg, uint64_t now);
void tcp_rate_delivered(struct tcp_pcb *pcb, struct tcp_rate_sample *rs,
			const struct tcp_seg *seg, uint64_t now);
void tcp_rate_gen(struct tcp_pcb *pcb, struct tcp_rate_sample *rs);
void tcp_rate_check_app_limited(struct tcp_pcb *pcb, u32_t pipe);
/* states with data of ours in flight that a timer may resend */
static inline int tcp_sending_state(const struct tcp_pcb *pcb)
{
	return pcb->state == ESTABLISHED || pcb->state == CLOSE_WAIT ||
	       pcb->state == FIN_WAIT_1 || pcb->state == CLOSING ||
	       pcb->state == LAST_ACK;
}
/* pacing, tcp_out.c */
void tcp_pace_timer_init(struct tcp_pcb *pcb);
uint64_t tcp_pace_rate(const struct tcp_pcb *pcb);
u32_t tcp_pace_quantum(const struct tcp_pcb *pcb, uint64_t rate);
/* RACK-TLP, tcp_rack.c */
void tcp_rack_delivered(struct tcp_pcb *pcb, const struct tcp_seg *seg,
			uint64_t now);
u32_t tcp_rack_detect_loss(struct tcp_pcb *pcb);
void tcp_rack_dsack(struct tcp_pcb *pcb, int dsack);
void tcp_rack_recovery_end(struct tcp_pcb *pcb);
struct tcp_seg *tcp_rack_rto_lost(struct tcp_pcb *pcb);
void tcp_tlp_schedule(struct tcp_pcb *pcb);
void tcp_tlp_process_ack(struct tcp_pcb *pcb, u32_t ackno, const u32_t *dsack_right,
			 int pure_dupack);
void tcp_xmit_timer_init(struct tcp_pcb *pcb);
void tcp_xmit_timer_stop(struct tcp_pcb *pcb);
err_t tcp_rexmit_rto_prepare(struct tcp_pcb *pcb);
void tcp_rexmit_rto_commit(struct tcp_pcb *pcb);
void tcp_rexmit_rto(struct tcp_pcb *pcb);
void tcp_rexmit_fast(struct tcp_pcb *pcb);
u32_t tcp_update_rcv_ann_wnd(struct tcp_pcb *pcb);

/**
 * This is the Nagle algorithm: try to combine user data to send as few TCP
 * segments as possible. Only send if
 * - no previously transmitted data on the connection remains unacknowledged or
 * - the TF_NODELAY flag is set (nagle algorithm turned off for this pcb) or
 * - the only unsent segment is full: with its options (the timestamps come off
 *   every segment's payload) as long as tcp_write() makes one, tcp_write_mss()
 *   (or there is more than one unsent segment)
 * - or if we are in fast-retransmit (TF_INFR)
 */
#define tcp_do_output_nagle(tpcb) ((((tpcb)->unacked == NULL) || \
                            ((tpcb)->flags & (TF_NODELAY | TF_INFR)) || \
                            (((tpcb)->unsent != NULL) && (((tpcb)->unsent->next != NULL) || \
                              ((tpcb)->unsent->len + DPIP_TCP_OPT_LENGTH((tpcb)->unsent->flags) >= tcp_write_mss(tpcb)))) || \
                            ((tcp_sndbuf(tpcb) == 0) || (tcp_sndqueuelen(tpcb) >= TCP_SND_QUEUELEN)) \
                            ) ? 1 : 0)

#define TCP_SEQ_LT(a,b)     (((u32_t)((u32_t)(a) - (u32_t)(b)) & 0x80000000u) != 0)
#define TCP_SEQ_LEQ(a,b)    (!(TCP_SEQ_LT(b,a)))
#define TCP_SEQ_GT(a,b)     TCP_SEQ_LT(b,a)
#define TCP_SEQ_GEQ(a,b)    TCP_SEQ_LEQ(b,a)
/* is b<=a<=c? */
#define TCP_SEQ_BETWEEN(a,b,c) (TCP_SEQ_GEQ(a,b) && TCP_SEQ_LEQ(a,c))

#ifndef TCP_TMR_INTERVAL
#define TCP_TMR_INTERVAL       250	/* The TCP timer interval in milliseconds. */
#endif				/* TCP_TMR_INTERVAL */

#ifndef TCP_SLOW_INTERVAL
#define TCP_SLOW_INTERVAL      (2*TCP_TMR_INTERVAL)	/* the coarse grained timeout in milliseconds */
#endif				/* TCP_SLOW_INTERVAL */

#define TCP_FIN_WAIT_TIMEOUT 20000	/* milliseconds */
#define TCP_SYN_RCVD_TIMEOUT 20000	/* milliseconds */

#define TCP_OOSEQ_TIMEOUT        6U	/* x RTO */
/* Smallest send MSS taken from a peer or a path MTU: room for options and
   data, and no flood of tiny segments (Linux uses 48). */
#define TCP_MIN_MSS              64U

#ifndef TCP_MSL
#define TCP_MSL 60000UL		/* The maximum segment lifetime in milliseconds */
#endif

/* Keepalive values, compliant with RFC 1122. Don't change this unless you know what you're doing */
#ifndef  TCP_KEEPIDLE_DEFAULT
#define  TCP_KEEPIDLE_DEFAULT     7200000UL	/* Default KEEPALIVE timer in milliseconds */
#endif

#ifndef  TCP_KEEPINTVL_DEFAULT
#define  TCP_KEEPINTVL_DEFAULT    75000UL	/* Default Time between KEEPALIVE probes in milliseconds */
#endif

#ifndef  TCP_KEEPCNT_DEFAULT
#define  TCP_KEEPCNT_DEFAULT      9U	/* Default Counter for KEEPALIVE probes */
#endif

#define TCP_TCPLEN(seg) ((seg)->len + (((TCPH_FLAGS((seg)->tcphdr) & (TCP_FIN | TCP_SYN)) != 0) ? 1U : 0U))

/** Flags used on input processing, not on pcb->flags
*/
#define TF_INPUT     (u8_t)0x04U	/* Connection in input processing. */
#define TF_RESET     (u8_t)0x08U	/* Connection was reset. */
#define TF_CLOSED    (u8_t)0x10U	/* Connection was successfully closed. */
#define TF_GOT_FIN   (u8_t)0x20U	/* Connection was closed by the remote end. */

#define TCP_EVENT_ACCEPT(lpcb,pcb,err,ret)                     \
  do {                                                         \
    if((lpcb)->accept != NULL)                                 \
      (ret) = (lpcb)->accept((pcb)->callback_arg,(pcb),(err)); \
    else (ret) = ERR_ARG;                                      \
  } while (0)

#define TCP_EVENT_SENT(pcb,space,ret)                          \
  do {                                                         \
    if((pcb)->sent != NULL)                                    \
      (ret) = (pcb)->sent((pcb)->callback_arg,(pcb),(space));  \
    else (ret) = ERR_OK;                                       \
  } while (0)

#define TCP_EVENT_RECV(pcb,p,err,ret)                          \
  do {                                                         \
    if((pcb)->recv != NULL) {                                  \
      (ret) = (pcb)->recv((pcb)->callback_arg,(pcb),(p),(err));\
    } else {                                                   \
      (ret) = tcp_recv_null(NULL, (pcb), (p), (err));          \
    }                                                          \
  } while (0)

#define TCP_EVENT_CLOSED(pcb,ret)                                \
  do {                                                           \
    if(((pcb)->recv != NULL)) {                                  \
      (ret) = (pcb)->recv((pcb)->callback_arg,(pcb),NULL,ERR_OK);\
    } else {                                                     \
      (ret) = ERR_OK;                                            \
    }                                                            \
  } while (0)

#define TCP_EVENT_CONNECTED(pcb,err,ret)                         \
  do {                                                           \
    if((pcb)->connected != NULL)                                 \
      (ret) = (pcb)->connected((pcb)->callback_arg,(pcb),(err)); \
    else (ret) = ERR_OK;                                         \
  } while (0)

#define TCP_EVENT_POLL(pcb,ret)                                \
  do {                                                         \
    if((pcb)->poll != NULL)                                    \
      (ret) = (pcb)->poll((pcb)->callback_arg,(pcb));          \
    else (ret) = ERR_OK;                                       \
  } while (0)

#define TCP_EVENT_ERR(errf,arg,err)                            \
  do {                                                         \
    if((errf) != NULL)                                         \
      (errf)((arg),(err));                                     \
  } while (0)

/* This structure represents a TCP segment on the unsent, unacked and ooseq queues */
struct tcp_seg {
	struct tcp_seg *next;	/* used when putting segments on a queue */
	struct rte_mbuf *p;	/* buffer containing data + TCP header */
	u16_t len;		/* the TCP length of this segment */
	u8_t flags;
#define TF_SEG_OPTS_MSS         (u8_t)0x01U	/* Include MSS option (only used in SYN segments) */
#define TF_SEG_OPTS_TS          (u8_t)0x02U	/* Include timestamp option. */
#define TF_SEG_OPTS_WND_SCALE   (u8_t)0x08U	/* Include WND SCALE option (only used in SYN segments) */
#define TF_SEG_OPTS_SACK_PERM   (u8_t)0x10U	/* Include SACK Permitted option (only used in SYN segments) */
/* loss recovery scoreboard (RFC 6675), for unacked segments */
#define TF_SEG_SACKED           (u8_t)0x20U	/* the peer has it: not resent */
#define TF_SEG_RETX             (u8_t)0x40U	/* resent in this recovery */
#define TF_SEG_REXMIT           (u8_t)0x80U	/* sent more than once: no RTT sample (Karn) */
	struct tcp_hdr *tcphdr;	/* the TCP header */
	uint64_t xmit_us;	/* last sent (sys_now_us()), 0 before */
	/* the connection's delivery state when it was last sent (tcp_rate.c) */
	uint64_t rs_delivered, rs_delivered_us, rs_first_send_us;
	u8_t rs_app_limited;
};

/* seg joins or leaves pcb->unacked, or is SACKed there: the counters
   tcp_pipe() and RACK read instead of walking the list */
static inline void tcp_unacked_in(struct tcp_pcb *pcb, const struct tcp_seg *seg)
{
	pcb->unacked_bytes += seg->len;
	if (seg->flags & TF_SEG_SACKED) {
		pcb->sacked_bytes += seg->len;
		pcb->sacked_segs++;
	}
	if (seg->flags & TF_SEG_REXMIT)
		pcb->rexmit_segs++;
}

static inline void tcp_unacked_out(struct tcp_pcb *pcb, const struct tcp_seg *seg)
{
	pcb->unacked_bytes -= seg->len;
	if (seg->flags & TF_SEG_SACKED) {
		pcb->sacked_bytes -= seg->len;
		pcb->sacked_segs--;
	}
	if (seg->flags & TF_SEG_REXMIT)
		pcb->rexmit_segs--;
	if (pcb->unacked_tail == seg)
		pcb->unacked_tail = NULL;
}

/* seg leaves pcb->unsent */
static inline void tcp_unsent_out(struct tcp_pcb *pcb, const struct tcp_seg *seg)
{
	if (pcb->unsent_tail == seg)
		pcb->unsent_tail = NULL;
}

/* The last segment of unsent, which is not empty.  The hint is on the
   list but may have segments behind it (a split, a requeued loss). */
static inline struct tcp_seg *tcp_unsent_last(struct tcp_pcb *pcb)
{
	struct tcp_seg *seg = pcb->unsent_tail != NULL ? pcb->unsent_tail : pcb->unsent;

	while (seg->next != NULL)
		seg = seg->next;
	pcb->unsent_tail = seg;
	return seg;
}

/* seg into the sequence-ordered list at or after link; the link after it,
   where a later segment's search may resume */
static inline struct tcp_seg **tcp_seg_insert(struct tcp_seg **link,
					      struct tcp_seg *seg)
{
	u32_t seq = rte_be_to_cpu_32(seg->tcphdr->sent_seq);

	while (*link != NULL &&
	       TCP_SEQ_LT(rte_be_to_cpu_32((*link)->tcphdr->sent_seq), seq))
		link = &(*link)->next;
	seg->next = *link;
	*link = seg;
	return &seg->next;
}

static inline void tcp_seg_sack(struct tcp_pcb *pcb, struct tcp_seg *seg)
{
	seg->flags |= TF_SEG_SACKED;
	pcb->sacked_bytes += seg->len;
	pcb->sacked_segs++;
}

#define DPIP_TCP_OPT_EOL        0
#define DPIP_TCP_OPT_NOP        1
#define DPIP_TCP_OPT_MSS        2
#define DPIP_TCP_OPT_WS         3
#define DPIP_TCP_OPT_SACK_PERM  4
#define DPIP_TCP_OPT_TS         8
#define DPIP_TCP_OPT_SACK       5

#define DPIP_TCP_OPT_LEN_MSS    4
#define DPIP_TCP_OPT_LEN_TS     10
#define DPIP_TCP_OPT_LEN_TS_OUT 12	/* aligned for output (includes NOP padding) */
#define DPIP_TCP_OPT_LEN_WS     3
#define DPIP_TCP_OPT_LEN_WS_OUT 4	/* aligned for output (includes NOP padding) */
#define DPIP_TCP_OPT_LEN_SACK_PERM     2
#define DPIP_TCP_OPT_LEN_SACK_PERM_OUT 4	/* aligned for output (includes NOP padding) */

#define DPIP_TCP_OPT_LENGTH(flags) \
  (((flags) & TF_SEG_OPTS_MSS       ? DPIP_TCP_OPT_LEN_MSS           : 0) + \
   ((flags) & TF_SEG_OPTS_TS        ? DPIP_TCP_OPT_LEN_TS_OUT        : 0) + \
   ((flags) & TF_SEG_OPTS_WND_SCALE ? DPIP_TCP_OPT_LEN_WS_OUT        : 0) + \
   ((flags) & TF_SEG_OPTS_SACK_PERM ? DPIP_TCP_OPT_LEN_SACK_PERM_OUT : 0))

/** This returns a TCP header option for MSS in an u32_t */
#define TCP_BUILD_MSS_OPTION(mss) rte_cpu_to_be_32(0x02040000 | ((mss) & 0xFFFF))

#define TCPWNDSIZE_F       U32_F
#define TCPWND_MIN16(x)    ((u16_t)((x) > 0xFFFF ? 0xFFFF : (x)))

/* The longest segment tcp_write() builds, options included: never more
   than half the largest window the peer has announced. */
static inline u16_t tcp_write_mss(const struct tcp_pcb *pcb)
{
	u16_t half = TCPWND_MIN16(pcb->snd_wnd_max / 2);

	return half != 0 && half < pcb->mss ? half : pcb->mss;
}

#define SND_WND_SCALE(pcb, wnd) (((wnd) << (pcb)->snd_scale))
#define TCP_WND_MAX(pcb)        ((tcpwnd_size_t)(((pcb)->flags & TF_WND_SCALE) ? TCP_WND : TCPWND_MIN16(TCP_WND)))
/* Increments a tcpwnd_size_t and holds at max value rather than rollover */
#define TCP_WND_INC(wnd, inc)   do { \
                                  if ((tcpwnd_size_t)(wnd + inc) >= wnd) { \
                                    wnd = (tcpwnd_size_t)(wnd + inc); \
                                  } else { \
                                    wnd = (tcpwnd_size_t)-1; \
                                  } \
                                } while(0)

/* Global variables: */
extern __thread u32_t tcp_ticks;
extern __thread u8_t tcp_active_pcbs_changed;

/* The TCP PCB lists. */
 TAILQ_HEAD(tcp_pcb_list, tcp_pcb);
typedef struct tcp_pcb_list *tcp_pcb_list_t;

extern __thread struct tcp_pcb_list tcp_listen_pcbs;
/* counts pcbs leaving any list: a caller that runs err callbacks samples
   it to learn whether one removed more than the pcb it was told of */
extern __thread unsigned tcp_pcb_removals;
extern __thread struct tcp_pcb_list tcp_active_pcbs;
extern __thread struct tcp_pcb_list tcp_tw_pcbs;

#define PCB_LIST_SUM 4

#define NUM_TCP_PCB_LISTS_NO_TIME_WAIT  3

/* Axioms about the above lists:
   1) Every TCP PCB that is not CLOSED is in one of the lists.
   2) A PCB is only in one of the lists.
   3) All PCBs in the tcp_listen_pcbs list is in LISTEN state.
   4) All PCBs in the tcp_tw_pcbs list is in TIME-WAIT state.
*/

/* Put a pcb on / take it off one of the lists.  Active and TIME-WAIT
   pcbs are also indexed by 4-tuple for tcp_pcb_lookup(). */
void tcp_pcb_register(struct tcp_pcb_list *list, struct tcp_pcb *pcb);
void tcp_pcb_unregister(struct tcp_pcb_list *list, struct tcp_pcb *pcb);
struct tcp_pcb *tcp_pcb_lookup(struct tcp_pcb_list *list,
			       const ip_addr_t *local, u16_t local_port,
			       const ip_addr_t *remote, u16_t remote_port);
/* ICMP destination unreachable about one of our segments. */
void tcp_icmp_unreach(const ip_addr_t *local, u16_t local_port,
		      const ip_addr_t *remote, u16_t remote_port, u32_t seq, int hard);

#define TCP_REG(pcbs, npcb) tcp_pcb_register(pcbs, npcb)

#define TCP_RMV(pcbs, npcb) tcp_pcb_unregister(pcbs, npcb)

#define TCP_REG_ACTIVE(npcb)                       \
  do {                                             \
    TCP_REG(&tcp_active_pcbs, npcb);               \
    tcp_active_pcbs_changed = 1;                   \
  } while (0)

#define TCP_RMV_ACTIVE(npcb)                       \
  do {                                             \
    TCP_RMV(&tcp_active_pcbs, npcb);               \
    tcp_active_pcbs_changed = 1;                   \
  } while (0)

#define TCP_PCB_REMOVE_ACTIVE(pcb)                 \
  do {                                             \
    tcp_pcb_remove(&tcp_active_pcbs, pcb);         \
    tcp_active_pcbs_changed = 1;                   \
  } while (0)

/* Internal functions: */
void tcp_pcb_purge(struct tcp_pcb *pcb);
void tcp_pcb_remove(tcp_pcb_list_t pcblist, struct tcp_pcb *pcb);

void tcp_segs_free(struct tcp_seg *seg);
void tcp_seg_free(struct tcp_seg *seg);
struct tcp_seg *tcp_seg_copy(struct tcp_seg *seg);

#define tcp_ack(pcb)                               \
  do {                                             \
    if((pcb)->flags & TF_ACK_DELAY) {              \
      tcp_clear_flags(pcb, TF_ACK_DELAY);          \
      tcp_ack_now(pcb);                            \
    }                                              \
    else {                                         \
      tcp_set_flags(pcb, TF_ACK_DELAY);            \
    }                                              \
  } while (0)

#define tcp_ack_now(pcb)                           \
  tcp_set_flags(pcb, TF_ACK_NOW)

err_t tcp_send_fin(struct tcp_pcb *pcb);
err_t tcp_enqueue_flags(struct tcp_pcb *pcb, u8_t flags);


void tcp_rst(const struct tcp_pcb *pcb, u32_t seqno, u32_t ackno,
	     const ip_addr_t * local_ip, const ip_addr_t * remote_ip,
	     u16_t local_port, u16_t remote_port,
             u8_t in_flags);
void tcp_rst_netif(struct netif *netif, u32_t seqno, u32_t ackno,
		   const ip_addr_t * local_ip, const ip_addr_t * remote_ip,
		   u16_t local_port, u16_t remote_port,
                   u8_t in_flags);

u32_t tcp_next_iss(struct tcp_pcb *pcb);

err_t tcp_keepalive(struct tcp_pcb *pcb);
err_t tcp_split_unsent_seg(struct tcp_pcb *pcb, u16_t split);
err_t tcp_zero_window_probe(struct tcp_pcb *pcb);
void tcp_trigger_input_pcb_close(struct tcp_pcb *pcb);

u16_t tcp_eff_send_mss_netif(u16_t sendmss, struct netif *outif,
			     const ip_addr_t * dest);
#define tcp_eff_send_mss(sendmss, src, dest) \
    tcp_eff_send_mss_netif(sendmss, ip_route(src, dest), dest)

err_t tcp_recv_null(void *arg, struct tcp_pcb *pcb, struct rte_mbuf *p,
		    err_t err);

void tcp_debug_print_state(enum tcp_state s);
const char *tcp_debug_state_str(enum tcp_state s);
s16_t tcp_pcbs_sane(void);

void tcp_netif_ip_addr_changed(const ip_addr_t * old_addr,
			       const ip_addr_t * new_addr);

void tcp_free_ooseq(struct tcp_pcb *pcb);

#ifdef __cplusplus
}
#endif
#endif				/* DPIP_HDR_TCP_PRIV_H */
