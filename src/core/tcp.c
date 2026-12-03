/**
 * @file
 * Transmission Control Protocol for IP
 * See also @ref tcp_raw
 *
 * @defgroup tcp_raw TCP
 * Transmission Control Protocol for IP<br>
 *
 * Common functions for the TCP implementation, such as functions
 * for manipulating the data structures and the TCP timer functions. TCP functions
 * related to input and output is found in tcp_in.c and tcp_out.c respectively.<br>
 *
 * TCP connection setup
 * --------------------
 * The functions used for setting up connections is similar to that of
 * the BSD socket API. A new TCP connection
 * identifier (i.e., a protocol control block - PCB) is created with the
 * tcp_new() function. This PCB can then be either set to listen for new
 * incoming connections or be explicitly connected to another host.
 * - tcp_new()
 * - tcp_bind()
 * - tcp_listen()
 * - tcp_accept()
 * - tcp_connect()
 *
 * Sending TCP data
 * ----------------
 * TCP data is sent by enqueueing the data with a call to tcp_write() and
 * triggering to send by calling tcp_output(). When the data is successfully
 * transmitted to the remote host, the application will be notified with a
 * call to a specified callback function.
 * - tcp_write()
 * - tcp_output()
 * - tcp_sent()
 *
 * Receiving TCP data
 * ------------------
 * TCP data reception is callback based - an application specified
 * callback function is called when new data arrives. When the
 * application has taken the data, it has to call the tcp_recved()
 * function to indicate that TCP can advertise a larger receive
 * window.
 * - tcp_recv()
 * - tcp_recved()
 *
 * Application polling
 * -------------------
 * When a connection is idle (i.e., no data is either transmitted or
 * received), dpIP will repeatedly poll the application by calling a
 * specified callback function. This can be used either as a watchdog
 * timer for killing connections that have stayed idle for too long, or
 * as a method of waiting for memory to become available. For instance,
 * if a call to tcp_write() has failed because memory wasn't available,
 * the application may use the polling functionality to call tcp_write()
 * again when the connection has been idle for a while.
 * - tcp_poll()
 *
 * Closing and aborting connections
 * --------------------------------
 * - tcp_close()
 * - tcp_abort()
 * - tcp_err()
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

#include "dpip/memp.h"
#include "dpip/tcp.h"
#include "dpip/priv/tcp_priv.h"
#include "dpip/debug.h"
#include "dpip/stats.h"
#include "dpip/ip6.h"
#include "dpip/ip6_addr.h"
#include "dpip/nd6.h"

#include <string.h>
#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_errno.h>

/* From http://www.iana.org/assignments/port-numbers:
   "The Dynamic and/or Private Ports are those from 49152 through 65535" */
#define TCP_LOCAL_PORT_RANGE_START        0xc000
#define TCP_LOCAL_PORT_RANGE_END          0xffff
#define TCP_ENSURE_LOCAL_PORT_RANGE(port) ((u16_t)(((port) & (u16_t)~TCP_LOCAL_PORT_RANGE_START) + TCP_LOCAL_PORT_RANGE_START))

/* in 64 bits: tcp_set_keepalive() takes any u32_t */
#define TCP_KEEP_DUR(pcb)   ((uint64_t)(pcb)->keep_cnt * (pcb)->keep_intvl)
#define TCP_KEEP_INTVL(pcb) ((uint64_t)(pcb)->keep_intvl)

static const char *const tcp_state_str[] = {
	"CLOSED",
	"LISTEN",
	"SYN_SENT",
	"SYN_RCVD",
	"ESTABLISHED",
	"FIN_WAIT_1",
	"FIN_WAIT_2",
	"CLOSE_WAIT",
	"CLOSING",
	"LAST_ACK",
	"TIME_WAIT"
};

/* last local TCP port */
static __thread u16_t tcp_port = TCP_LOCAL_PORT_RANGE_START;
/* pcbs on any list per ephemeral port: accepted ones share their listener's */
static __thread u32_t tcp_port_users[TCP_LOCAL_PORT_RANGE_END - TCP_LOCAL_PORT_RANGE_START];

static void tcp_port_use(u16_t port, int d)
{
	if (port >= TCP_LOCAL_PORT_RANGE_START && port < TCP_LOCAL_PORT_RANGE_END)
		tcp_port_users[port - TCP_LOCAL_PORT_RANGE_START] += d;
}

/* Incremented every coarse grained timer shot (typically every 500 ms). */
__thread u32_t tcp_ticks;
/* a timeout doubles the RTO, up to this many times over */
#define TCP_RTO_MAX_BACKOFF 7

/* Times per slowtmr hits */
static const u8_t tcp_persist_backoff[7] = { 3, 6, 12, 24, 48, 96, 120 };

/** List of all TCP PCBs bound but not yet (connected || listening) */
static __thread struct tcp_pcb_list tcp_bound_pcbs;
/** List of all TCP PCBs in LISTEN state */
__thread struct tcp_pcb_list tcp_listen_pcbs;
/** List of all TCP PCBs that are in a state in which they accept or send data. */
__thread struct tcp_pcb_list tcp_active_pcbs;
/** List of all TCP PCBs in TIME-WAIT state */
__thread struct tcp_pcb_list tcp_tw_pcbs;

/** An array with all (non-temporary) PCB lists */
static __thread tcp_pcb_list_t tcp_pcb_lists[PCB_LIST_SUM];	/* set in tcp_init */

__thread u8_t tcp_active_pcbs_changed;

/** Timer counter to handle calling slow-timer from tcp_tmr() */
static __thread u8_t tcp_timer;
static __thread u8_t tcp_timer_ctr;
/* set by tcp_fini: tcp_new refuses, so an err callback that reconnects cannot loop */
static __thread int tcp_closing;
static u16_t tcp_new_port(void);

static err_t tcp_close_shutdown_fin(struct tcp_pcb *pcb);

/* ---- connection lookup ----------------------------------------------- */

/* Active and TIME-WAIT pcbs are indexed by 4-tuple in an rte_hash per
   list.  A pcb the table could not take (TCP_PCB_HASH_ENTRIES reached, or
   no table) is counted so that tcp_pcb_lookup() falls back to walking the
   list. */
__thread unsigned tcp_half_open;
static __thread struct tcp_pcb_list tcp_half_open_pcbs;
static __thread struct rte_hash *tcp_active_hash, *tcp_tw_hash;
static __thread unsigned tcp_active_unhashed, tcp_tw_unhashed;
__thread unsigned tcp_pcb_removals;	/* did an err callback unlink others? */
static unsigned tcp_hash_seq;	/* unique table names across instances */

struct tcp_pcb_key {
	u8_t type;
	u8_t local_zone, remote_zone;
	u8_t pad;
	u16_t local_port, remote_port;
	u8_t local[16], remote[16];
};

static void tcp_pcb_key_set(struct tcp_pcb_key *k, const ip_addr_t *local,
			    u16_t local_port, const ip_addr_t *remote,
			    u16_t remote_port)
{
	memset(k, 0, sizeof(*k));
	k->type = IP_GET_TYPE(local);
	k->local_port = local_port;
	k->remote_port = remote_port;
	if (IP_IS_V6(local)) {
		memcpy(k->local, ip_2_ip6(local)->addr, 16);
		memcpy(k->remote, ip_2_ip6(remote)->addr, 16);
		k->local_zone = ip6_addr_zone(ip_2_ip6(local));
		k->remote_zone = ip6_addr_zone(ip_2_ip6(remote));
	} else {
		memcpy(k->local, &ip_2_ip4(local)->addr, 4);
		memcpy(k->remote, &ip_2_ip4(remote)->addr, 4);
	}
}

static struct rte_hash *tcp_hash_create(const char *tag)
{
	struct rte_hash_parameters params = { 0 };
	char name[RTE_HASH_NAMESIZE];
	struct rte_hash *h;

	/* unique across an EAL's processes within the 21 chars "HT_EXT_" leaves */
	snprintf(name, sizeof(name), "dpip_%x_%u_%s", (unsigned)getpid(),
		 __atomic_add_fetch(&tcp_hash_seq, 1, __ATOMIC_RELAXED), tag);
	params.name = name;
	params.entries = TCP_PCB_HASH_ENTRIES;
	params.key_len = sizeof(struct tcp_pcb_key);
	params.socket_id = rte_socket_id();
	/* keyed: CRC is linear, so colliding 4-tuples could be computed */
	params.hash_func = rte_jhash;
	params.hash_func_init_val = DPIP_RAND();
	params.extra_flag = RTE_HASH_EXTRA_FLAGS_EXT_TABLE;
	h = rte_hash_create(&params);
	if (h == NULL)
		DPIP_LOG(ERR, "tcp: no %s lookup table (%s), walking the list instead\n",
			 tag, rte_strerror(rte_errno));
	return h;
}

static struct rte_hash **tcp_hash_for(struct tcp_pcb_list *list, unsigned **unhashed)
{
	if (list == &tcp_active_pcbs) {
		*unhashed = &tcp_active_unhashed;
		return &tcp_active_hash;
	}
	if (list == &tcp_tw_pcbs) {
		*unhashed = &tcp_tw_unhashed;
		return &tcp_tw_hash;
	}
	return NULL;
}

void tcp_half_open_add(struct tcp_pcb *pcb)
{
	TAILQ_INSERT_TAIL(&tcp_half_open_pcbs, pcb, half_open);
	tcp_half_open++;
}

void tcp_half_open_del(struct tcp_pcb *pcb)
{
	TAILQ_REMOVE(&tcp_half_open_pcbs, pcb, half_open);
	tcp_half_open--;
}

void tcp_pcb_register(struct tcp_pcb_list *list, struct tcp_pcb *pcb)
{
	unsigned *unhashed;
	struct rte_hash **h = tcp_hash_for(list, &unhashed);
	struct tcp_pcb_key key;

	TAILQ_INSERT_TAIL(list, pcb, next);
	tcp_port_use(pcb->local_port, 1);
	if (h == NULL)
		return;
	if (list == &tcp_active_pcbs && pcb->state == SYN_RCVD)
		tcp_half_open_add(pcb);
	tcp_pcb_key_set(&key, &pcb->local_ip, pcb->local_port,
			&pcb->remote_ip, pcb->remote_port);
	if (*h == NULL || rte_hash_add_key_data(*h, &key, pcb) < 0)
		(*unhashed)++;
}

void tcp_pcb_unregister(struct tcp_pcb_list *list, struct tcp_pcb *pcb)
{
	unsigned *unhashed;
	struct rte_hash **h = tcp_hash_for(list, &unhashed);
	struct tcp_pcb_key key;

	TAILQ_REMOVE(list, pcb, next);
	tcp_pcb_removals++;
	tcp_port_use(pcb->local_port, -1);
	if (h == NULL)
		return;
	if (list == &tcp_active_pcbs && pcb->state == SYN_RCVD)
		tcp_half_open_del(pcb);
	tcp_pcb_key_set(&key, &pcb->local_ip, pcb->local_port,
			&pcb->remote_ip, pcb->remote_port);
	if (*h == NULL || rte_hash_del_key(*h, &key) < 0)
		(*unhashed)--;
}

struct tcp_pcb *tcp_pcb_lookup(struct tcp_pcb_list *list,
			       const ip_addr_t *local, u16_t local_port,
			       const ip_addr_t *remote, u16_t remote_port)
{
	unsigned *unhashed;
	struct rte_hash **h = tcp_hash_for(list, &unhashed);
	struct tcp_pcb_key key;
	struct tcp_pcb *pcb;
	void *data;

	if (h != NULL && *h != NULL) {
		tcp_pcb_key_set(&key, local, local_port, remote, remote_port);
		if (rte_hash_lookup_data(*h, &key, &data) >= 0)
			return data;
		if (*unhashed == 0)
			return NULL;
	}
	TAILQ_FOREACH(pcb, list, next) {
		if (pcb->local_port == local_port &&
		    pcb->remote_port == remote_port &&
		    ip_addr_eq(&pcb->remote_ip, remote) &&
		    ip_addr_eq(&pcb->local_ip, local))
			return pcb;
	}
	return NULL;
}

void tcp_icmp_unreach(const ip_addr_t *local, u16_t local_port,
		      const ip_addr_t *remote, u16_t remote_port, u32_t seq, int hard)
{
	struct tcp_pcb *pcb = tcp_pcb_lookup(&tcp_active_pcbs, local, local_port,
					     remote, remote_port);

	/* RFC 1122 4.2.3.9: a hard error ends a connection attempt; anything
	   else is left to the retransmission timers.  RFC 5927 4.1: it must
	   quote our SYN (seqno lastack), which a blind forger cannot. */
	if (pcb != NULL && pcb->state == SYN_SENT && hard && seq == pcb->lastack) {
		DPIP_DEBUGF(TCP_DEBUG, ("tcp_icmp_unreach: aborting connect to port %"
					U16_F "\n", remote_port));
		tcp_abandon(pcb, 0);
	}
}

void tcp_init(void)
{
	/* announceable with the scale (RFC 7323: at most 14) */
	RTE_BUILD_BUG_ON(TCP_RCV_SCALE > 14);
	RTE_BUILD_BUG_ON(TCP_WND > (0xFFFFUL << TCP_RCV_SCALE));
	RTE_BUILD_BUG_ON(TCP_SND_QUEUELEN > TCP_SNDQUEUELEN_OVERFLOW);

	TAILQ_INIT(&tcp_bound_pcbs);
	TAILQ_INIT(&tcp_listen_pcbs);
	TAILQ_INIT(&tcp_active_pcbs);
	TAILQ_INIT(&tcp_tw_pcbs);
	memset(tcp_port_users, 0, sizeof(tcp_port_users));
	tcp_active_hash = tcp_hash_create("active");
	tcp_tw_hash = tcp_hash_create("tw");
	tcp_active_unhashed = tcp_tw_unhashed = 0;
	tcp_half_open = 0;
	TAILQ_INIT(&tcp_half_open_pcbs);
	tcp_pcb_lists[0] = &tcp_listen_pcbs;
	tcp_pcb_lists[1] = &tcp_bound_pcbs;
	tcp_pcb_lists[2] = &tcp_active_pcbs;
	tcp_pcb_lists[3] = &tcp_tw_pcbs;
	tcp_closing = 0;
	tcp_cc_default_reset();
	tcp_port = TCP_ENSURE_LOCAL_PORT_RANGE(DPIP_RAND());
}

/* ---- RTT and RTO ------------------------------------------------------ */

static void tcp_minwin_update(struct tcp_minwin *m, u32_t win_ms, u32_t now, u32_t v)
{
	u32_t quarter = win_ms / 4, n;

	if (m->start_ms == 0 && m->slot[0] == 0) {
		/* first sample: every slot starts empty */
		m->slot[0] = m->slot[1] = m->slot[2] = m->slot[3] = UINT32_MAX;
		m->start_ms = now;
	}
	for (n = 0; n < 4 && now - m->start_ms >= quarter; n++) {
		m->cur = (m->cur + 1) & 3;
		m->slot[m->cur] = UINT32_MAX;
		m->start_ms += quarter;
	}
	if (now - m->start_ms >= quarter)
		m->start_ms = now;	/* idle for a whole window */
	if (v < m->slot[m->cur])
		m->slot[m->cur] = v;
}

u32_t tcp_minwin_get(const struct tcp_minwin *m)
{
	u32_t v = UINT32_MAX;
	int i;

	for (i = 0; i < 4; i++)
		v = RTE_MIN(v, m->slot[i]);
	return v == UINT32_MAX ? 0 : v;
}

/* RFC 6298 2.2, 2.3 */
void tcp_rtt_sample(struct tcp_pcb *pcb, u32_t rtt_us)
{
	if (rtt_us == 0)
		rtt_us = 1;
	if (pcb->srtt_us == 0) {
		pcb->srtt_us = rtt_us;
		pcb->rttvar_us = rtt_us / 2;
	} else {
		u32_t delta = pcb->srtt_us > rtt_us ? pcb->srtt_us - rtt_us
						    : rtt_us - pcb->srtt_us;

		pcb->rttvar_us = pcb->rttvar_us - pcb->rttvar_us / 4 + delta / 4;
		pcb->srtt_us = pcb->srtt_us - pcb->srtt_us / 8 + rtt_us / 8;
	}
	tcp_minwin_update(&pcb->min_rtt, TCP_MIN_RTT_WIN_MS, sys_now(), rtt_us);
	pcb->rto = tcp_rto_ticks(pcb);
}

/* RTO in TCP_SLOW_INTERVAL ticks, before backoff: srtt + max(G, 4 rttvar)
   with G the timer's granularity, at least TCP_RTO_MIN_MS (RFC 6298 2.4),
   DPIP_TCP_RTO_TIME before the first sample. */
s16_t tcp_rto_ticks(const struct tcp_pcb *pcb)
{
	const u32_t tick_us = TCP_SLOW_INTERVAL * 1000U;
	uint64_t rto_us;

	if (pcb->srtt_us == 0)
		return DPIP_TCP_RTO_TIME / TCP_SLOW_INTERVAL;
	rto_us = (uint64_t)pcb->srtt_us + RTE_MAX(tick_us, 4 * pcb->rttvar_us);
	rto_us = RTE_MAX(rto_us, (uint64_t)TCP_RTO_MIN_MS * 1000U);
	return (s16_t)RTE_MIN((rto_us + tick_us - 1) / tick_us, 0x7FFFU);
}

void tcp_get_info(const struct tcp_pcb *pcb, struct tcp_conn_info *info)
{
	const struct tcp_seg *seg;

	memset(info, 0, sizeof(*info));
	info->state = pcb->state;
	info->mss = pcb->mss;
	if (pcb->flags & TF_WND_SCALE) {
		info->snd_wscale = pcb->snd_scale;
		info->rcv_wscale = pcb->rcv_scale;
	}
	info->sack = !!(pcb->flags & TF_SACK);
	info->timestamps = !!(pcb->flags & TF_TIMESTAMP);
	info->in_recovery = !!(pcb->flags & TF_INFR);
	info->srtt_us = pcb->srtt_us;
	info->rttvar_us = pcb->rttvar_us;
	info->min_rtt_us = tcp_minwin_get(&pcb->min_rtt);
	info->rto_ms = (u32_t)pcb->rto * TCP_SLOW_INTERVAL;
	info->cwnd = pcb->cwnd;
	info->ssthresh = pcb->ssthresh;
	info->snd_wnd = pcb->snd_wnd;
	info->rcv_wnd = pcb->rcv_wnd;
	info->in_flight = tcp_pipe(pcb);
	for (seg = pcb->unsent; seg != NULL; seg = seg->next)
		info->unsent += seg->len;
	info->bytes_sent = pcb->stats.sent;
	info->bytes_retrans = pcb->stats.retrans;
	info->bytes_acked = pcb->stats.acked;
	info->bytes_received = pcb->stats.received;
	info->segs_retrans = pcb->stats.segs_retrans;
	info->recoveries = pcb->stats.recoveries;
	info->timeouts = pcb->stats.timeouts;
	info->tlps = pcb->stats.tlps;
	info->undos = pcb->stats.undos;
	info->reordering = pcb->rack_reo_seen;
	info->cc = pcb->cc->name;
	info->pacing_rate = tcp_pace_rate(pcb);
	info->delivery_rate = pcb->delivery_rate;
	info->app_limited = pcb->app_limited != 0;
}

void tcp_set_keepalive(struct tcp_pcb *pcb, u32_t idle_ms, u32_t intvl_ms,
		       u32_t cnt)
{
	DPIP_ERROR("tcp_set_keepalive: invalid pcb", pcb != NULL, return);
	if (idle_ms == 0) {
		ip_reset_option(pcb, SOF_KEEPALIVE);
		return;
	}
	pcb->keep_idle = idle_ms;
	pcb->keep_intvl = RTE_MAX(intvl_ms, (u32_t)TCP_SLOW_INTERVAL);	/* one probe per slow tick */
	pcb->keep_cnt = RTE_MAX(RTE_MIN(cnt, 255U), 1U);	/* keep_cnt_sent is 8 bits */
	ip_set_option(pcb, SOF_KEEPALIVE);
}

void tcp_fini(void)
{
	struct tcp_pcb *pcb;

	tcp_closing = 1;
	/* aborting runs err callbacks, which may abort other connections */
	while ((pcb = TAILQ_FIRST(&tcp_active_pcbs)) != NULL)
		tcp_abort(pcb);
	while ((pcb = TAILQ_FIRST(&tcp_tw_pcbs)) != NULL)
		tcp_abort(pcb);
	while ((pcb = TAILQ_FIRST(&tcp_listen_pcbs)) != NULL)
		tcp_close(pcb);
	while ((pcb = TAILQ_FIRST(&tcp_bound_pcbs)) != NULL)
		tcp_close(pcb);
	rte_hash_free(tcp_active_hash);
	rte_hash_free(tcp_tw_hash);
	tcp_active_hash = tcp_tw_hash = NULL;
}

/** Free a tcp pcb */
void tcp_free(struct tcp_pcb *pcb)
{
	DPIP_ASSERT("tcp_free: LISTEN", pcb->state != LISTEN);
	tcp_xmit_timer_stop(pcb);
	dpip_timer_stop(&pcb->pace_timer);
	memp_free(MEMP_TCP_PCB, pcb);
}

/**
 * Called periodically to dispatch TCP timers.
 */
void tcp_tmr(void)
{
	/* Call tcp_fasttmr() every 250 ms */
	tcp_fasttmr();

	if (++tcp_timer & 1) {
		/* Call tcp_slowtmr() every 500 ms, i.e., every other timer
		   tcp_tmr() is called. */
		tcp_slowtmr();
	}
}

/* A listener is going: its half-open connections would call its accept
   function with its argument, so they go too. */
static void tcp_listen_closed(struct tcp_pcb *lpcb)
{
	struct tcp_pcb *pcb, *next;

	for (pcb = TAILQ_FIRST(&tcp_active_pcbs); pcb != NULL; pcb = next) {
		next = TAILQ_NEXT(pcb, next);
		if (pcb->listener == lpcb)
			tcp_abort(pcb);	/* no err callback yet: frees only it */
	}
}

/**
 * Closes the TX side of a connection held by the PCB.
 * For tcp_close(), a RST is sent if the application didn't receive all data
 * (tcp_recved() not called for all data passed to recv callback).
 *
 * Listening pcbs are freed and may not be referenced any more.
 * Connection pcbs are freed if not yet connected and may not be referenced
 * any more. If a connection is established (at least SYN received or in
 * a closing state), the connection is closed, and put in a closing state.
 * The pcb is then automatically freed in tcp_slowtmr(). It is therefore
 * unsafe to reference it.
 *
 * @param pcb the tcp_pcb to close
 * @return ERR_OK if connection has been closed
 *         another err_t if closing failed and pcb is not freed
 */
static err_t tcp_close_shutdown(struct tcp_pcb *pcb, u8_t rst_on_unacked_data)
{
	DPIP_ASSERT("tcp_close_shutdown: invalid pcb", pcb != NULL);

	if (rst_on_unacked_data
	    && ((pcb->state == ESTABLISHED) || (pcb->state == CLOSE_WAIT))) {
		if (pcb->rcv_wnd != TCP_WND_MAX(pcb)) {
			/* Not all data received by application, send RST to tell the remote
			   side about this. */
			DPIP_ASSERT("pcb->flags & TF_RXCLOSED",
				    pcb->flags & TF_RXCLOSED);

			/* don't call tcp_abort here: we must not deallocate the pcb since
			   that might not be expected when calling tcp_close */
			tcp_rst(pcb, pcb->snd_nxt, pcb->rcv_nxt, &pcb->local_ip,
				&pcb->remote_ip, pcb->local_port,
				pcb->remote_port, 0);

			tcp_pcb_purge(pcb);
			/* Deallocate the pcb since we already sent a RST for it */
			if (pcb->recv_flags & TF_INPUT) {
				/* in its own input: tcp_input unlinks and frees it
				   once the callback returns; nothing more to send */
				tcp_clear_flags(pcb, TF_ACK_DELAY | TF_ACK_NOW);
				tcp_trigger_input_pcb_close(pcb);
			} else {
				TCP_RMV_ACTIVE(pcb);
				tcp_free(pcb);
			}
			return ERR_OK;
		}
	}

	/* - states which free the pcb are handled here,
	   - states which send FIN and change state are handled in tcp_close_shutdown_fin() */
	switch (pcb->state) {
	case CLOSED:
		/* Closing a pcb in the CLOSED state might seem erroneous,
		 * however, it is in this state once allocated and as yet unused
		 * and the user needs some way to free it should the need arise.
		 * Calling tcp_close() with a pcb that has already been closed, (i.e. twice)
		 * or for a pcb that has been used and then entered the CLOSED state
		 * is erroneous, but this should never happen as the pcb has in those cases
		 * been freed, and so any remaining handles are bogus. */
		if (pcb->local_port != 0) {
			TCP_RMV(&tcp_bound_pcbs, pcb);
		}
		tcp_free(pcb);
		break;
	case LISTEN:
		tcp_listen_closed(pcb);
		tcp_pcb_remove(&tcp_listen_pcbs, pcb);
		tcp_free(pcb);
		break;
	case SYN_SENT:
		TCP_PCB_REMOVE_ACTIVE(pcb);
		tcp_free(pcb);
		break;
	default:
		/* under TF_RXCLOSED only progress refreshes tmr: the closing states time out from here */
		pcb->tmr = tcp_ticks;
		return tcp_close_shutdown_fin(pcb);
	}
	return ERR_OK;
}

static err_t tcp_close_shutdown_fin(struct tcp_pcb *pcb)
{
	err_t err;
	DPIP_ASSERT("pcb != NULL", pcb != NULL);

	switch (pcb->state) {
	case SYN_RCVD:
		err = tcp_send_fin(pcb);
		if (err == ERR_OK) {
			tcp_half_open_del(pcb);
			pcb->state = FIN_WAIT_1;
		}
		break;
	case ESTABLISHED:
		err = tcp_send_fin(pcb);
		if (err == ERR_OK) {
			pcb->state = FIN_WAIT_1;
		}
		break;
	case CLOSE_WAIT:
		err = tcp_send_fin(pcb);
		if (err == ERR_OK) {
			pcb->state = LAST_ACK;
		}
		break;
	default:
		/* Has already been closed, do nothing. */
		return ERR_OK;
	}

	if (err == ERR_OK) {
		/* To ensure all data has been sent when tcp_close returns, we have
		   to make sure tcp_output doesn't fail.
		   Since we don't really have to ensure all data has been sent when tcp_close
		   returns (unsent data is sent from tcp timer functions, also), we don't care
		   for the return value of tcp_output for now. */
		tcp_output(pcb);
	} else if (err == ERR_MEM) {
		/* Mark this pcb for closing. Closing is retried from tcp_tmr. */
		tcp_set_flags(pcb, TF_CLOSEPEND);
		/* We have to return ERR_OK from here to indicate to the callers that this
		   pcb should not be used any more as it will be freed soon via tcp_tmr.
		   This is OK here since sending FIN does not guarantee a time frame for
		   actually freeing the pcb, either (it is left in closure states for
		   remote ACK or timeout) */
		return ERR_OK;
	}
	return err;
}

/**
 * @ingroup tcp_raw
 * Closes the connection held by the PCB.
 *
 * Listening pcbs are freed and may not be referenced any more.
 * Connection pcbs are freed if not yet connected and may not be referenced
 * any more. If a connection is established (at least SYN received or in
 * a closing state), the connection is closed, and put in a closing state.
 * The pcb is then automatically freed in tcp_slowtmr(). It is therefore
 * unsafe to reference it (unless an error is returned).
 *
 * The function may return ERR_MEM if no memory
 * was available for closing the connection. If so, the application
 * should wait and try again either by using the acknowledgment
 * callback or the polling functionality. If the close succeeds, the
 * function returns ERR_OK.
 *
 * @param pcb the tcp_pcb to close
 * @return ERR_OK if connection has been closed
 *         another err_t if closing failed and pcb is not freed
 */
err_t tcp_close(struct tcp_pcb *pcb)
{

	DPIP_ERROR("tcp_close: invalid pcb", pcb != NULL, return ERR_ARG);
	DPIP_DEBUGF(TCP_DEBUG, ("tcp_close: closing in %s\n", tcp_state_str[pcb->state]));

	if (pcb->state != LISTEN) {
		/* Set a flag not to receive any more data... */
		tcp_set_flags(pcb, TF_RXCLOSED);
	}
	/* ... and close */
	return tcp_close_shutdown(pcb, 1);
}

/**
 * @ingroup tcp_raw
 * Causes all or part of a full-duplex connection of this PCB to be shut down.
 * This doesn't deallocate the PCB unless shutting down both sides!  (The
 * stack does when the connection has ended both ways: err callback, ERR_CLSD.)
 * Shutting down both sides is the same as calling tcp_close, so if it succeeds
 * (i.e. returns ER_OK), the PCB must not be referenced any more!
 *
 * @param pcb PCB to shutdown
 * @param shut_rx shut down receive side if this is != 0
 * @param shut_tx shut down send side if this is != 0
 * @return ERR_OK if shutdown succeeded (or the PCB has already been shut down)
 *         another err_t on error.
 */
err_t tcp_shutdown(struct tcp_pcb *pcb, int shut_rx, int shut_tx)
{

	DPIP_ERROR("tcp_shutdown: invalid pcb", pcb != NULL, return ERR_ARG);

	if (pcb->state == LISTEN) {
		return ERR_CONN;
	}
	if (shut_rx) {
		/* shut down the receive side: set a flag not to receive any more data... */
		tcp_set_flags(pcb, TF_RXCLOSED);
		if (shut_tx) {
			/* shutting down the tx AND rx side is the same as closing for the raw API */
			return tcp_close_shutdown(pcb, 1);
		}
	}
	if (shut_tx) {
		/* This can't happen twice since if it succeeds, the pcb's state is changed.
		   Only close in these states as the others directly deallocate the PCB */
		switch (pcb->state) {
		case SYN_RCVD:
		case ESTABLISHED:
		case CLOSE_WAIT:
			return tcp_close_shutdown(pcb, (u8_t) shut_rx);
		default:
			/* Not (yet?) connected, cannot shutdown the TX side as that would bring us
			   into CLOSED state, where the PCB is deallocated. */
			return ERR_CONN;
		}
	}
	return ERR_OK;
}

/**
 * Abandons a connection and optionally sends a RST to the remote
 * host.  Deletes the local protocol control block. This is done when
 * a connection is killed because of shortage of memory.
 *
 * @param pcb the tcp_pcb to abort
 * @param reset boolean to indicate whether a reset should be sent
 */
void tcp_abandon(struct tcp_pcb *pcb, int reset)
{
	u32_t seqno, ackno;
	tcp_err_fn errf;
	void *errf_arg;

	DPIP_ERROR("tcp_abandon: invalid pcb", pcb != NULL, return);

	if (pcb->state == LISTEN) {
		tcp_close(pcb);
		return;
	}
	/* Figure out on which TCP PCB list we are, and remove us. If we
	   are in an active state, call the receive function associated with
	   the PCB with a NULL argument, and send an RST to the remote end. */
	if (pcb->state == TIME_WAIT) {
		/* shut for sending only, it is still the application's:
		   told as when LAST-ACK completes */
		errf = (pcb->flags & TF_RXCLOSED) ? NULL : pcb->errf;
		errf_arg = pcb->callback_arg;
		tcp_pcb_remove(&tcp_tw_pcbs, pcb);
		tcp_free(pcb);
		TCP_EVENT_ERR(errf, errf_arg, ERR_CLSD);
	} else {
		int send_rst = 0;
		u16_t local_port = 0;
		seqno = pcb->snd_nxt;
		ackno = pcb->rcv_nxt;
		errf = pcb->errf;
		errf_arg = pcb->callback_arg;
		if (pcb->state == CLOSED) {
			if (pcb->local_port != 0) {
				/* bound, not yet opened */
				TCP_RMV(&tcp_bound_pcbs, pcb);
			}
		} else {
			send_rst = reset;
			local_port = pcb->local_port;
			TCP_PCB_REMOVE_ACTIVE(pcb);
		}
		if (send_rst) {
			DPIP_DEBUGF(TCP_RST_DEBUG,
				    ("tcp_abandon: sending RST\n"));
			tcp_rst(pcb, seqno, ackno, &pcb->local_ip,
				&pcb->remote_ip, local_port, pcb->remote_port, 0);
		}
		tcp_free(pcb);
		TCP_EVENT_ERR(errf, errf_arg, ERR_ABRT);
	}
}

/**
 * @ingroup tcp_raw
 * Aborts the connection by sending a RST (reset) segment to the remote
 * host. The pcb is deallocated. This function never fails.
 *
 * ATTENTION: When calling this from one of the TCP callbacks, make
 * sure you always return ERR_ABRT (and never return ERR_ABRT otherwise
 * or you will risk accessing deallocated memory or memory leaks!
 *
 * @param pcb the tcp pcb to abort
 */
void tcp_abort(struct tcp_pcb *pcb)
{
	tcp_abandon(pcb, 1);
}

/**
 * @ingroup tcp_raw
 * Binds the connection to a local port number and IP address. If the
 * IP address is not given (i.e., ipaddr == IP_ANY_TYPE), the connection is
 * bound to all local IP addresses.
 * If another connection is bound to the same port, the function will
 * return ERR_USE, otherwise ERR_OK is returned.
 *
 * @param pcb the tcp_pcb to bind
 * @param ipaddr the local ip address to bind to (use IPx_ADDR_ANY to bind
 *        to any local address
 * @param port the local port to bind to
 * @return ERR_USE if the port is already in use
 *         ERR_VAL if bind failed because the PCB is not in a valid state
 *         ERR_OK if bound
 */
err_t tcp_bind(struct tcp_pcb *pcb, const ip_addr_t *ipaddr, u16_t port)
{
	int i;
	int max_pcb_list = PCB_LIST_SUM;
	struct tcp_pcb *cpcb;
	ip_addr_t zoned_ipaddr;


	/* Don't propagate NULL pointer (IPv4 ANY) to subsequent functions */
	if (ipaddr == NULL) {
		ipaddr = IP4_ADDR_ANY;
	}

	DPIP_ERROR("tcp_bind: invalid pcb", pcb != NULL, return ERR_ARG);

	DPIP_ERROR("tcp_bind: can only bind in state CLOSED",
		   pcb->state == CLOSED, return ERR_VAL);
	DPIP_ERROR("tcp_bind: already bound", pcb->local_port == 0,
		   return ERR_VAL);

	/* Unless the REUSEADDR flag is set,
	   we have to check the pcbs in TIME-WAIT state, also.
	   We do not dump TIME_WAIT pcb's; they can still be matched by incoming
	   packets using both local and remote IP addresses and ports to distinguish.
	 */
	if (ip_get_option(pcb, SOF_REUSEADDR)) {
		max_pcb_list = NUM_TCP_PCB_LISTS_NO_TIME_WAIT;
	}

	/* If the given IP address should have a zone but doesn't, assign one now.
	 * This is legacy support: scope-aware callers should always provide properly
	 * zoned source addresses. Do the zone selection before the address-in-use
	 * check below; as such we have to make a temporary copy of the address. */
	if (IP_IS_V6(ipaddr)
	    && ip6_addr_lacks_zone(ip_2_ip6(ipaddr), IP6_UNICAST)) {
		ip_addr_copy(zoned_ipaddr, *ipaddr);
		ip6_addr_select_zone(ip_2_ip6(&zoned_ipaddr),
				     ip_2_ip6(&zoned_ipaddr));
		ipaddr = &zoned_ipaddr;
	}


	if (port == 0) {
		port = tcp_new_port();
		if (port == 0) {
			return ERR_BUF;
		}
	} else {
		/* Check if the address already is in use (on all lists) */
		for (i = 0; i < max_pcb_list; i++) {
			TAILQ_FOREACH(cpcb, tcp_pcb_lists[i], next) {
				if (cpcb->local_port == port) {
					/* Omit checking for the same port if both pcbs have REUSEADDR set.
					   For SO_REUSEADDR, the duplicate-check for a 5-tuple is done in
					   tcp_connect. */
					if (ip_get_option(pcb, SOF_REUSEADDR) &&
					    ip_get_option(cpcb,
							  SOF_REUSEADDR)) {
						continue;
					}

					/* @todo: check accept_any_ip_version */
					if ((IP_IS_V6(ipaddr) ==
					     IP_IS_V6_VAL(cpcb->local_ip))
					    && (ip_addr_isany(&cpcb->local_ip)
						|| ip_addr_isany(ipaddr)
						|| ip_addr_eq(&cpcb->local_ip,
							      ipaddr))) {
						return ERR_USE;
					}
				}
			}
		}
	}

	if (!ip_addr_isany(ipaddr)
	    || (IP_GET_TYPE(ipaddr) != IP_GET_TYPE(&pcb->local_ip))
	    ) {
		ip_addr_set(&pcb->local_ip, ipaddr);
	}
	pcb->local_port = port;
	TCP_REG(&tcp_bound_pcbs, pcb);
	DPIP_DEBUGF(TCP_DEBUG, ("tcp_bind: bind to port %" U16_F "\n", port));
	return ERR_OK;
}

/**
 * @ingroup tcp_raw
 * Binds the connection to a netif and IP address.
 * After calling this function, all packets received via this PCB
 * are guaranteed to have come in via the specified netif, and all
 * outgoing packets will go out via the specified netif.
 *
 * @param pcb the tcp_pcb to bind.
 * @param netif the netif to bind to. Can be NULL.
 */
void tcp_bind_netif(struct tcp_pcb *pcb, const struct netif *netif)
{
	if (netif != NULL) {
		pcb->netif_idx = netif_get_index(netif);
	} else {
		pcb->netif_idx = NETIF_NO_INDEX;
	}
}

/**
 * @ingroup tcp_raw
 * Set the state of the connection to be LISTEN, which means that it
 * is able to accept incoming connections. Setting the
 * connection to LISTEN is an irreversible process.
 * When an incoming connection is accepted, the function specified with
 * the tcp_accept() function will be called. The pcb has to be bound
 * to a local port with the tcp_bind() function.
 *
 * @param pcb to listen on
 * @return the error reason; ERR_VAL if unbound
 *
 */
err_t tcp_listen(struct tcp_pcb *pcb)
{

	DPIP_ERROR("tcp_listen: invalid pcb", pcb != NULL, return ERR_ARG);
	DPIP_ERROR("tcp_listen: pcb not in CLOSED state", pcb->state == CLOSED,
		   return ERR_CLSD);
	DPIP_ERROR("tcp_listen: pcb not bound", pcb->local_port != 0, return ERR_VAL);

	if (ip_get_option(pcb, SOF_REUSEADDR)) {
		struct tcp_pcb *lpcb;
		/* Since SOF_REUSEADDR allows reusing a local address before the pcb's usage
		   is declared (listen-/connection-pcb), we have to make sure now that
		   this port is only used once for every local IP. */
		TAILQ_FOREACH(lpcb, &tcp_listen_pcbs, next) {
			if ((lpcb->local_port == pcb->local_port) &&
			    ip_addr_eq(&lpcb->local_ip, &pcb->local_ip)) {
				/* this address/port is already used */
				return ERR_USE;
			}
		}
	}

	pcb->state = LISTEN;
	TCP_RMV(&tcp_bound_pcbs, pcb);
	TCP_REG(&tcp_listen_pcbs, pcb);

	return ERR_OK;
}

/**
 * Update the state that tracks the available window space to advertise.
 *
 * Returns how much extra window would be advertised if we sent an
 * update now.
 */
u32_t tcp_update_rcv_ann_wnd(struct tcp_pcb *pcb)
{
	u32_t new_right_edge;

	DPIP_ASSERT("tcp_update_rcv_ann_wnd: invalid pcb", pcb != NULL);
	new_right_edge = pcb->rcv_nxt + pcb->rcv_wnd;

	if (TCP_SEQ_GEQ
	    (new_right_edge,
	     pcb->rcv_ann_right_edge + RTE_MIN((TCP_WND / 2), pcb->mss))) {
		/* we can advertise more window */
		pcb->rcv_ann_wnd = pcb->rcv_wnd;
		return new_right_edge - pcb->rcv_ann_right_edge;
	} else {
		if (TCP_SEQ_GT(pcb->rcv_nxt, pcb->rcv_ann_right_edge)) {
			/* Can happen due to other end sending out of advertised window,
			 * but within actual available (but not yet advertised) window */
			pcb->rcv_ann_wnd = 0;
		} else {
			/* keep the right edge of window constant */
			u32_t new_rcv_ann_wnd =
			    pcb->rcv_ann_right_edge - pcb->rcv_nxt;
		pcb->rcv_ann_wnd = (tcpwnd_size_t) new_rcv_ann_wnd;
		}
		return 0;
	}
}

/**
 * @ingroup tcp_raw
 * This function should be called by the application when it has
 * processed the data. The purpose is to advertise a larger window
 * when the data has been processed.
 *
 * @param pcb the tcp_pcb for which data is read
 * @param len the amount of bytes that have been read by the application
 */
void tcp_recved(struct tcp_pcb *pcb, u32_t len)
{
	u32_t wnd_inflation;
	tcpwnd_size_t rcv_wnd;

	DPIP_ERROR("tcp_recved: invalid pcb", pcb != NULL, return);

	if (pcb->state < ESTABLISHED) {
		return;
	}

	rcv_wnd = (tcpwnd_size_t) (pcb->rcv_wnd + len);
	if ((rcv_wnd > TCP_WND_MAX(pcb)) || (rcv_wnd < pcb->rcv_wnd)) {
		/* window got too big or tcpwnd_size_t overflow */
		DPIP_DEBUGF(TCP_DEBUG,
			    ("tcp_recved: window got too big or tcpwnd_size_t overflow\n"));
		pcb->rcv_wnd = TCP_WND_MAX(pcb);
	} else {
		pcb->rcv_wnd = rcv_wnd;
	}

	wnd_inflation = tcp_update_rcv_ann_wnd(pcb);

	/* If the change in the right edge of window is significant (default
	 * watermark is TCP_WND/4), then send an explicit update now.
	 * Otherwise wait for a packet to be sent in the normal course of
	 * events (or more window to be available later) */
	if (wnd_inflation >= (unsigned)TCP_WND_UPDATE_THRESHOLD) {
		tcp_ack_now(pcb);
		tcp_output(pcb);
	}

	DPIP_DEBUGF(TCP_WND_DEBUG,
		    ("tcp_recved: received %" U32_F " bytes, wnd %" TCPWNDSIZE_F
		     " (%" TCPWNDSIZE_F ").\n", len, pcb->rcv_wnd,
		     (tcpwnd_size_t) (TCP_WND_MAX(pcb) - pcb->rcv_wnd)));
}

/**
 * Allocate a new local TCP port.
 *
 * @return a new (free) local TCP port number
 */
static u16_t tcp_new_port(void)
{
	u16_t n;

	for (n = 0; n < TCP_LOCAL_PORT_RANGE_END - TCP_LOCAL_PORT_RANGE_START; n++) {
		/* from 0xffff the increment wraps to 0, below the range */
		tcp_port++;
		if (tcp_port == TCP_LOCAL_PORT_RANGE_END ||
		    tcp_port < TCP_LOCAL_PORT_RANGE_START) {
			tcp_port = TCP_LOCAL_PORT_RANGE_START;
		}
		if (tcp_port_users[tcp_port - TCP_LOCAL_PORT_RANGE_START] == 0)
			return tcp_port;
	}
	return 0;
}

/**
 * @ingroup tcp_raw
 * Connects to another host. The function given as the "connected"
 * argument will be called when the connection has been established.
 *  Sets up the pcb to connect to the remote host and sends the
 * initial SYN segment which opens the connection.
 *
 * The tcp_connect() function returns immediately; it does not wait for
 * the connection to be properly setup. Instead, it will call the
 * function specified as the fourth argument (the "connected" argument)
 * when the connection is established. If the connection could not be
 * properly established, either because the other host refused the
 * connection or because the other host didn't answer, the "err"
 * callback function of this pcb (registered with tcp_err, see below)
 * will be called.
 *
 * The tcp_connect() function can return ERR_MEM if no memory is
 * available for enqueueing the SYN segment. If the SYN indeed was
 * enqueued successfully, the tcp_connect() function returns ERR_OK.
 *
 * @param pcb the tcp_pcb used to establish the connection
 * @param ipaddr the remote ip address to connect to
 * @param port the remote tcp port to connect to
 * @param connected callback function to call when connected (on error,
                    the err callback will be called)
 * @return ERR_VAL if invalid arguments are given
 *         ERR_OK if connect request has been sent
 *         other err_t values if connect request couldn't be sent
 */
err_t
tcp_connect(struct tcp_pcb *pcb, const ip_addr_t *ipaddr, u16_t port,
	    tcp_connected_fn connected)
{
	struct netif *netif = NULL;
	err_t ret;
	u32_t iss;
	u16_t old_local_port;
	ip_addr_t old_local_ip;

	DPIP_ERROR("tcp_connect: invalid pcb", pcb != NULL, return ERR_ARG);
	DPIP_ERROR("tcp_connect: invalid ipaddr", ipaddr != NULL,
		   return ERR_ARG);

	DPIP_ERROR("tcp_connect: can only connect from state CLOSED",
		   pcb->state == CLOSED, return ERR_ISCONN);
	if (!ip_addr_isany(&pcb->local_ip) &&
	    IP_GET_TYPE(&pcb->local_ip) != IP_GET_TYPE(ipaddr)) {
		return ERR_VAL;	/* bound to the other family */
	}

	DPIP_DEBUGF(TCP_DEBUG, ("tcp_connect to port %" U16_F "\n", port));
	ip_addr_set(&pcb->remote_ip, ipaddr);
	pcb->remote_port = port;

	if (pcb->netif_idx != NETIF_NO_INDEX) {
		netif = netif_get_by_index(pcb->netif_idx);
	} else {
		/* check if we have a route to the remote host */
		netif = ip_route(&pcb->local_ip, &pcb->remote_ip);
	}
	if (netif != NULL &&
	    (ip_addr_ismulticast(&pcb->remote_ip) ||
	     (IP_IS_V4_VAL(pcb->remote_ip) &&
	      ip4_addr_isbroadcast(ip_2_ip4(&pcb->remote_ip), netif)))) {
		/* RFC 9293 MUST-46: no connections to broadcast/multicast */
		return ERR_VAL;
	}
	if (netif == NULL) {
		/* Don't even try to send a SYN packet if we have no route since that will fail. */
		return ERR_RTE;
	}

	/* check if local IP has been assigned to pcb, if not, get one */
	old_local_ip = pcb->local_ip;
	if (ip_addr_isany(&pcb->local_ip)) {
		const ip_addr_t *local_ip =
		    ip_netif_get_local_ip(netif, ipaddr);
		if (local_ip == NULL) {
			return ERR_RTE;
		}
		ip_addr_copy(pcb->local_ip, *local_ip);
	}

	/* If the given IP address should have a zone but doesn't, assign one now.
	 * Given that we already have the target netif, this is easy and cheap. */
	if (IP_IS_V6(&pcb->remote_ip) &&
	    ip6_addr_lacks_zone(ip_2_ip6(&pcb->remote_ip), IP6_UNICAST)) {
		ip6_addr_assign_zone(ip_2_ip6(&pcb->remote_ip), IP6_UNICAST,
				     netif);
	}


	old_local_port = pcb->local_port;
	if (pcb->local_port == 0) {
		pcb->local_port = tcp_new_port();
		if (pcb->local_port == 0) {
			pcb->local_ip = old_local_ip;
			return ERR_BUF;
		}
	} else if (ip_get_option(pcb, SOF_REUSEADDR) &&
		   (tcp_pcb_lookup(&tcp_active_pcbs, &pcb->local_ip, pcb->local_port,
				   &pcb->remote_ip, port) != NULL ||
		    tcp_pcb_lookup(&tcp_tw_pcbs, &pcb->local_ip, pcb->local_port,
				   &pcb->remote_ip, port) != NULL)) {
		pcb->local_ip = old_local_ip;
		return ERR_USE;	/* the 4-tuple is taken (linux: EISCONN) */
	}

	iss = tcp_next_iss(pcb);
	pcb->rcv_nxt = 0;
	pcb->snd_nxt = iss;
	pcb->lastack = iss - 1;
	pcb->rack_end_seq = pcb->rack_fack = iss;
	pcb->snd_wl2 = iss - 1;
	pcb->snd_lbb = iss - 1;
	/* Start with a window that does not need scaling. When window scaling is
	   enabled and used, the window is enlarged when both sides agree on scaling. */
	pcb->rcv_wnd = pcb->rcv_ann_wnd = TCPWND_MIN16(TCP_WND);
	pcb->rcv_ann_right_edge = pcb->rcv_nxt;
	pcb->snd_wnd = TCP_WND;
	/* The send MSS is updated when an MSS option is received. */
	pcb->mss = tcp_eff_send_mss_netif(tcp_initial_mss(&pcb->remote_ip), netif, &pcb->remote_ip);
	pcb->cwnd = 1;
	pcb->connected = connected;

	/* Send a SYN together with the MSS option. */
	ret = tcp_enqueue_flags(pcb, TCP_SYN);
	if (ret == ERR_OK) {
		/* SYN segment was enqueued, changed the pcbs state now */
		pcb->state = SYN_SENT;
		if (old_local_port != 0) {
			TCP_RMV(&tcp_bound_pcbs, pcb);
		}
		TCP_REG_ACTIVE(pcb);

		tcp_output(pcb);
	} else {
		/* as it was: a CLOSED pcb with a port is on the bound list */
		pcb->local_port = old_local_port;
		pcb->local_ip = old_local_ip;
	}
	return ret;
}

/**
 * Called every 500 ms and implements the retransmission timer and the timer that
 * removes PCBs that have been in TIME-WAIT for enough time. It also increments
 * various timers such as the inactivity timer in each PCB.
 *
 * Automatically called from tcp_tmr().
 */
void tcp_slowtmr(void)
{
	struct tcp_pcb *pcb, *next;
	u8_t pcb_remove;	/* flag if a PCB should be removed */
	u8_t pcb_reset;		/* flag if a RST should be sent when removing */
	err_t err;

	err = ERR_OK;

	++tcp_ticks;
	++tcp_timer_ctr;

 tcp_slowtmr_start:
	/* Steps through all of the active PCBs. */
	pcb = TAILQ_FIRST(&tcp_active_pcbs);
	if (pcb == NULL) {
		DPIP_DEBUGF(TCP_DEBUG, ("tcp_slowtmr: no active pcbs\n"));
	}
	while (pcb != NULL) {
		next = TAILQ_NEXT(pcb, next);

		DPIP_ASSERT("tcp_slowtmr: active pcb->state != CLOSED",
			    pcb->state != CLOSED);
		DPIP_ASSERT("tcp_slowtmr: active pcb->state != LISTEN",
			    pcb->state != LISTEN);
		DPIP_ASSERT("tcp_slowtmr: active pcb->state != TIME-WAIT",
			    pcb->state != TIME_WAIT);
		if (pcb->last_timer == tcp_timer_ctr) {
			/* skip this pcb, we have already processed it */
			pcb = next;
			continue;
		}
		pcb->last_timer = tcp_timer_ctr;

		pcb_remove = 0;
		pcb_reset = 0;

		if (pcb->state == SYN_SENT && pcb->nrtx >= TCP_SYNMAXRTX) {
			++pcb_remove;
			DPIP_DEBUGF(TCP_DEBUG,
				    ("tcp_slowtmr: max SYN retries reached\n"));
		} else if (pcb->nrtx >= TCP_MAXRTX) {
			++pcb_remove;
			DPIP_DEBUGF(TCP_DEBUG,
				    ("tcp_slowtmr: max DATA retries reached\n"));
		} else {
			/* An ACK may have taken the segment being probed with
			   (a probe's byte acknowledged with the window open), or
			   data went out: nothing left to persist for. */
			if (pcb->persist_backoff > 0 &&
			    (pcb->unsent == NULL || pcb->unacked != NULL)) {
				pcb->persist_backoff = 0;
				pcb->persist_cnt = 0;
				pcb->persist_probe = 0;
			}
			if (pcb->persist_backoff > 0) {
				if (pcb->persist_probe >= TCP_MAXRTX) {
					++pcb_remove;	/* max probes reached */
				} else {
					u8_t backoff_cnt =
					    tcp_persist_backoff[pcb->
								persist_backoff
								- 1];
					if (pcb->persist_cnt < backoff_cnt) {
						pcb->persist_cnt++;
					}
					if (pcb->persist_cnt >= backoff_cnt) {
						int next_slot = 1;	/* increment timer to next slot */
						/* If snd_wnd is zero, send 1 byte probes */
						if (pcb->snd_wnd == 0) {
							if (tcp_zero_window_probe(pcb) != ERR_OK) {
								next_slot = 0;	/* try probe again with current slot */
							}
							/* snd_wnd not fully closed, split unsent head and fill window */
						} else {
							if (tcp_split_unsent_seg
							    (pcb,
							     (u16_t)RTE_MIN(pcb->snd_wnd,
									    (u32_t)pcb->mss)) ==
							    ERR_OK) {
								if (tcp_output
								    (pcb) ==
								    ERR_OK) {
									/* sending will cancel persist timer, else retry with current slot */
									next_slot
									    = 0;
								}
							}
						}
						if (next_slot) {
							pcb->persist_cnt = 0;
							if (pcb->
							    persist_backoff <
							    sizeof
							    (tcp_persist_backoff))
							{
								pcb->
								    persist_backoff++;
							}
						}
					}
				}
			} else {
				/* Increase the retransmission timer if it is running */
				if ((pcb->rtime >= 0) && (pcb->rtime < 0x7FFF)) {
					++pcb->rtime;
				}

				if (pcb->rtime >= pcb->rto) {
					/* Time for a retransmission. */
					DPIP_DEBUGF(TCP_RTO_DEBUG,
						    ("tcp_slowtmr: rtime %"
						     S16_F " pcb->rto %" S16_F
						     "\n", pcb->rtime,
						     pcb->rto));
					/* the first timeout of an episode; another
					   before its end leaves ssthresh alone, and
					   so does one in a fast recovery, which
					   answered this loss when it began (as
					   Linux's tcp_enter_loss) */
					int first_rto = !(pcb->flags & (TF_RTO | TF_INFR));
					int lost = tcp_rexmit_rto_prepare(pcb) == ERR_OK;

					/* If prepare phase fails but we have unsent data but no unacked data,
					   still execute the backoff calculations below, as this means we somehow
					   failed to send segment. */
					if (lost || ((pcb->unacked == NULL)
						     && (pcb->unsent != NULL))) {
						/* Double the RTO, in SYN-SENT too (RFC 6298 5.5,
						   RFC 9293 MUST-23).  From what it is, not by
						   nrtx: the ACK of a resent segment starts the
						   retries over but brings no RTT sample (Karn),
						   and the RTO stays backed off until one (RFC
						   6298 5); tcp_rtt_sample() and the end of the
						   handshake bring it back. */
						{
							int calc_rto =
							    RTE_MIN(2 * pcb->rto,
								    tcp_rto_ticks(pcb) <<
								    TCP_RTO_MAX_BACKOFF);

							pcb->rto =
							    (s16_t)
							    RTE_MIN(calc_rto,
								    0x7FFF);
						}

						/* Reset the retransmission timer. */
						pcb->rtime = 0;

						/* nothing was in flight: a send that
						   failed here is no loss on the path */
						if (lost)
							tcp_cc_rto(pcb, first_rto);

						/* The following needs to be called AFTER cwnd is set to one
						   mss - STJ */
						tcp_rexmit_rto_commit(pcb);
					}
				}
			}
		}
		/* Check if this PCB has stayed too long in FIN-WAIT-2 */
		if (pcb->state == FIN_WAIT_2) {
			/* If this PCB is in FIN_WAIT_2 because of SHUT_WR don't let it time out. */
			if (pcb->flags & TF_RXCLOSED) {
				/* PCB was fully closed (either through close() or SHUT_RDWR):
				   normal FIN-WAIT timeout handling. */
				if ((u32_t) (tcp_ticks - pcb->tmr) >
				    TCP_FIN_WAIT_TIMEOUT / TCP_SLOW_INTERVAL) {
					++pcb_remove;
					DPIP_DEBUGF(TCP_DEBUG,
						    ("tcp_slowtmr: removing pcb stuck in FIN-WAIT-2\n"));
				}
			}
		}

		/* Check if KEEPALIVE should be sent */
		if (ip_get_option(pcb, SOF_KEEPALIVE) &&
		    ((pcb->state == ESTABLISHED) ||
		     (pcb->state == CLOSE_WAIT))) {
			if ((u32_t) (tcp_ticks - pcb->tmr) >
			    (pcb->keep_idle +
			     TCP_KEEP_DUR(pcb)) / TCP_SLOW_INTERVAL) {
				DPIP_DEBUGF(TCP_DEBUG,
					    ("tcp_slowtmr: KEEPALIVE timeout. Aborting connection to %s\n",
					     ipaddr_ntoa(&pcb->remote_ip)));

				++pcb_remove;
				++pcb_reset;
			} else if ((u32_t) (tcp_ticks - pcb->tmr) >
				   (pcb->keep_idle +
				    pcb->keep_cnt_sent * TCP_KEEP_INTVL(pcb))
				   / TCP_SLOW_INTERVAL) {
				err = tcp_keepalive(pcb);
				if (err == ERR_OK) {
					pcb->keep_cnt_sent++;
				}
			}
		}

		/* If this PCB has queued out of sequence data, but has been
		   inactive for too long, will drop the data (it will eventually
		   be retransmitted). */
		if (pcb->ooseq != NULL &&
		    (tcp_ticks - pcb->tmr >=
		     (u32_t) pcb->rto * TCP_OOSEQ_TIMEOUT)) {
			DPIP_DEBUGF(TCP_CWND_DEBUG,
				    ("tcp_slowtmr: dropping OOSEQ queued data\n"));
			tcp_free_ooseq(pcb);
		}

		/* Check if this PCB has stayed too long in SYN-RCVD */
		if (pcb->state == SYN_RCVD) {
			if ((u32_t) (tcp_ticks - pcb->tmr) >
			    TCP_SYN_RCVD_TIMEOUT / TCP_SLOW_INTERVAL) {
				++pcb_remove;
				DPIP_DEBUGF(TCP_DEBUG,
					    ("tcp_slowtmr: removing pcb stuck in SYN-RCVD\n"));
			}
		}

		/* LAST-ACK, and FIN-WAIT-1/CLOSING once closed: the application cannot
		   abort them, and a peer ACKing every window probe would hold them;
		   2 MSL from the close or the last MSS acked */
		if ((pcb->state == LAST_ACK || ((pcb->flags & TF_RXCLOSED) &&
		     (pcb->state == FIN_WAIT_1 || pcb->state == CLOSING))) &&
		    (u32_t) (tcp_ticks - pcb->tmr) >
		    2 * TCP_MSL / TCP_SLOW_INTERVAL) {
			++pcb_remove;
			pcb_reset = pcb->state != LAST_ACK;
			DPIP_DEBUGF(TCP_DEBUG,
				    ("tcp_slowtmr: removing pcb stuck in %s\n",
				     tcp_state_str[pcb->state]));
		}

		/* If the PCB should be removed, do it. */
		if (pcb_remove) {
			tcp_err_fn err_fn = pcb->errf;
			void *err_arg;
			tcp_pcb_purge(pcb);
			/* Remove PCB from tcp_active_pcbs list. */
			TCP_RMV(&tcp_active_pcbs, pcb);

			if (pcb_reset) {
				tcp_rst(pcb, pcb->snd_nxt, pcb->rcv_nxt,
					&pcb->local_ip, &pcb->remote_ip,
					pcb->local_port, pcb->remote_port, 0);
			}

			err_arg = pcb->callback_arg;
			tcp_free(pcb);

			tcp_active_pcbs_changed = 0;
			TCP_EVENT_ERR(err_fn, err_arg, ERR_ABRT);
			if (tcp_active_pcbs_changed) {
				goto tcp_slowtmr_start;
			}
		} else {

			/* We check if we should poll the connection. */
			++pcb->polltmr;
			if (pcb->polltmr >= pcb->pollinterval) {
				pcb->polltmr = 0;
				tcp_active_pcbs_changed = 0;
				TCP_EVENT_POLL(pcb, err);
				if (tcp_active_pcbs_changed) {
					goto tcp_slowtmr_start;
				}
				/* if err == ERR_ABRT, pcb is already deallocated */
				if (err == ERR_OK) {
					tcp_output(pcb);
				}
			}
		}

		pcb = next;
	}

	/* Steps through all of the TIME-WAIT PCBs. */
	pcb = TAILQ_FIRST(&tcp_tw_pcbs);
	while (pcb != NULL) {
		next = TAILQ_NEXT(pcb, next);

		DPIP_ASSERT("tcp_slowtmr: TIME-WAIT pcb->state == TIME-WAIT",
			    pcb->state == TIME_WAIT);

		/* Check if this PCB has stayed long enough in TIME-WAIT */
		if ((u32_t) (tcp_ticks - pcb->tmr) >
		    2 * TCP_MSL / TCP_SLOW_INTERVAL) {
			unsigned removals = tcp_pcb_removals;

			tcp_abandon(pcb, 0);
			/* its err callback unlinked others, maybe next */
			if (tcp_pcb_removals - removals > 1)
				next = TAILQ_FIRST(&tcp_tw_pcbs);
		}

		pcb = next;
	}
}

/**
 * Is called every TCP_TMR_INTERVAL (250 ms) and sends delayed ACKs or pending FINs.
 *
 * Automatically called from tcp_tmr().
 */
void tcp_fasttmr(void)
{
	struct tcp_pcb *pcb;

	TAILQ_FOREACH(pcb, &tcp_active_pcbs, next) {
		/* send delayed ACKs */
		if (pcb->flags & TF_ACK_DELAY) {
			DPIP_DEBUGF(TCP_DEBUG,
				    ("tcp_fasttmr: delayed ACK\n"));
			tcp_ack_now(pcb);
			tcp_output(pcb);
		}
		/* send pending FIN */
		if (pcb->flags & TF_CLOSEPEND) {
			DPIP_DEBUGF(TCP_DEBUG,
				    ("tcp_fasttmr: pending FIN\n"));
			tcp_clear_flags(pcb, TF_CLOSEPEND);
			tcp_close_shutdown_fin(pcb);
		}
	}
}

/**
 * Deallocates a list of TCP segments (tcp_seg structures).
 *
 * @param seg tcp_seg list of TCP segments to free
 */
void tcp_segs_free(struct tcp_seg *seg)
{
	while (seg != NULL) {
		struct tcp_seg *next = seg->next;
		tcp_seg_free(seg);
		seg = next;
	}
}

/**
 * Frees a TCP segment (tcp_seg structure).
 *
 * @param seg single tcp_seg to free
 */
void tcp_seg_free(struct tcp_seg *seg)
{
	if (seg != NULL) {
		if (seg->p != NULL) {
			rte_pktmbuf_free(seg->p);
			seg->p = NULL;
		}
		memp_free(MEMP_TCP_SEG, seg);
	}
}

/**
 * Returns a copy of the given TCP segment.
 * The mbuf and data are not copied, only the pointers
 *
 * @param seg the old tcp_seg
 * @return a copy of seg
 */
struct tcp_seg *tcp_seg_copy(struct tcp_seg *seg)
{
	struct tcp_seg *cseg;

	DPIP_ASSERT("tcp_seg_copy: invalid seg", seg != NULL);

	cseg = (struct tcp_seg *)memp_malloc(MEMP_TCP_SEG);
	if (cseg == NULL) {
		return NULL;
	}
	memcpy((u8_t *) cseg, (const u8_t *)seg, sizeof(struct tcp_seg));
	rte_pktmbuf_refcnt_update(cseg->p, 1);	/* walks the whole chain */
	return cseg;
}

/**
 * Default receive callback that is called if the user didn't register
 * a recv callback for the pcb.
 */
err_t
tcp_recv_null(void *arg, struct tcp_pcb *pcb, struct rte_mbuf *p, err_t err)
{
	DPIP_UNUSED_ARG(arg);

	DPIP_ERROR("tcp_recv_null: invalid pcb", pcb != NULL, return ERR_ARG);

	if (p != NULL) {
		tcp_recved(pcb, rte_pktmbuf_pkt_len(p));
		rte_pktmbuf_free(p);
	} else if (err == ERR_OK) {
		return tcp_close(pcb);
	}
	return ERR_OK;
}

/**
 * Kills the oldest connection that is in a specific state.
 * Called when no more control blocks are available, for TIME_WAIT,
 * LAST_ACK and CLOSING.
 *
 * @return 1 if one was killed
 */
static int tcp_kill_state(enum tcp_state state)
{
	struct tcp_pcb_list *list = state == TIME_WAIT ? &tcp_tw_pcbs : &tcp_active_pcbs;
	struct tcp_pcb *pcb, *inactive;
	u32_t inactivity;

	DPIP_ASSERT("invalid state",
		    state == TIME_WAIT || state == CLOSING || state == LAST_ACK);

	inactivity = 0;
	inactive = NULL;
	/* the oldest pcb in that state */
	TAILQ_FOREACH(pcb, list, next) {
		if (pcb->state == state && !(pcb->recv_flags & TF_INPUT)) {
			if ((u32_t) (tcp_ticks - pcb->tmr) >= inactivity) {
				inactivity = tcp_ticks - pcb->tmr;
				inactive = pcb;
			}
		}
	}
	if (inactive == NULL)
		return 0;
	DPIP_DEBUGF(TCP_DEBUG,
		    ("tcp_kill_state: killing oldest %s PCB %p (%"
		     S32_F ")\n", tcp_state_str[state],
		     (void *)inactive, inactivity));
	/* Don't send a RST, since no data is lost. */
	tcp_abandon(inactive, 0);
	return 1;
}

int tcp_recycle_half_open(const struct tcp_pcb *except)
{
	struct tcp_pcb *pcb = TAILQ_FIRST(&tcp_half_open_pcbs);

	while (pcb != NULL && (pcb == except || (pcb->recv_flags & TF_INPUT)))
		pcb = TAILQ_NEXT(pcb, half_open);
	if (pcb == NULL)
		return 0;
	DPIP_DEBUGF(TCP_DEBUG, ("tcp_recycle_half_open: killing PCB %p\n", (void *)pcb));
	tcp_abandon(pcb, 0);
	return 1;
}

/**
 * @ingroup tcp_raw
 * Allocate a new tcp_pcb structure, on no list until tcp_bind().  When
 * the allocator is out of blocks, connections that are on their way out
 * (TIME-WAIT, LAST-ACK, CLOSING) are recycled, then the oldest half-open
 * one: a SYN flood then costs other new connections a retry, never an
 * established one.  Nor the pcb whose input is running a callback that
 * got here: tcp_input still uses it.
 *
 * @return a new tcp_pcb that initially is in state CLOSED
 */
struct tcp_pcb *tcp_new(void)
{
	static const enum tcp_state reclaim[] = { TIME_WAIT, LAST_ACK, CLOSING };
	struct tcp_pcb *pcb;
	unsigned i;

	if (tcp_closing)
		return NULL;
	pcb = memp_malloc(MEMP_TCP_PCB);
	for (i = 0; pcb == NULL && i < RTE_DIM(reclaim); i++)
		if (tcp_kill_state(reclaim[i]))
			pcb = memp_malloc(MEMP_TCP_PCB);
	if (pcb == NULL && tcp_recycle_half_open(NULL))
		pcb = memp_malloc(MEMP_TCP_PCB);
	if (pcb != NULL) {
		/* zero out the whole pcb, so there is no need to initialize members to zero */
		memset(pcb, 0, sizeof(struct tcp_pcb));
		tcp_xmit_timer_init(pcb);
		tcp_pace_timer_init(pcb);
		tcp_cc_init(pcb, NULL);
		pcb->snd_buf = TCP_SND_BUF;
		/* Start with a window that does not need scaling. When window scaling is
		   enabled and used, the window is enlarged when both sides agree on scaling. */
		pcb->rcv_wnd = pcb->rcv_ann_wnd = TCPWND_MIN16(TCP_WND);
		pcb->ttl = IP_DEFAULT_TTL;
		/* The default send MSS (RFC 9293 3.7.1) until the peer's MSS
		   option and the path MTU say otherwise. */
		pcb->mss = INITIAL_MSS;
		/* Set initial TCP's retransmission timeout to 3000 ms by default.
		   This value could be configured in opts.h */
		pcb->rto = DPIP_TCP_RTO_TIME / TCP_SLOW_INTERVAL;
		pcb->rtime = -1;
		pcb->cwnd = 1;
		pcb->tmr = tcp_ticks;
		pcb->last_timer = tcp_timer_ctr;

		/* RFC 5681 recommends setting ssthresh arbitrarily high and gives an example
		   of using the largest advertised receive window.  We've seen complications with
		   receiving TCPs that use window scaling and/or window auto-tuning where the
		   initial advertised window is very small and then grows rapidly once the
		   connection is established. To avoid these complications, we set ssthresh to the
		   largest effective cwnd (amount of in-flight data) that the sender can have. */
		pcb->ssthresh = TCP_SND_BUF;
		pcb->rack_reo_mult = 1;

		pcb->recv = tcp_recv_null;

		/* Init KEEPALIVE timer */
		pcb->keep_idle = TCP_KEEPIDLE_DEFAULT;

		pcb->keep_intvl = TCP_KEEPINTVL_DEFAULT;
		pcb->keep_cnt = TCP_KEEPCNT_DEFAULT;
	}
	return pcb;
}

/**
 * @ingroup tcp_raw
 * Creates a new TCP protocol control block but doesn't
 * place it on any of the TCP PCB lists.
 * The pcb is not put on any list until binding using tcp_bind().
 *
 * @param type IP address type, see @ref dpip_ip_addr_type definitions.
 * If you want to listen to IPv4 and IPv6 (dual-stack) connections,
 * supply @ref IPADDR_TYPE_ANY as argument and bind to @ref IP_ANY_TYPE.
 * @return a new tcp_pcb that initially is in state CLOSED
 */
struct tcp_pcb *tcp_new_ip_type(u8_t type)
{
	struct tcp_pcb *pcb;
	pcb = tcp_new();

	if (pcb != NULL) {
		IP_SET_TYPE_VAL(pcb->local_ip, type);
		IP_SET_TYPE_VAL(pcb->remote_ip, type);
	}

	return pcb;
}

/**
 * @ingroup tcp_raw
 * Specifies the program specific state that should be passed to all
 * other callback functions. The "pcb" argument is the current TCP
 * connection control block, and the "arg" argument is the argument
 * that will be passed to the callbacks.
 *
 * @param pcb tcp_pcb to set the callback argument
 * @param arg void pointer argument to pass to callback functions
 */
void tcp_arg(struct tcp_pcb *pcb, void *arg)
{
	/* This function is allowed to be called for both listen pcbs and
	   connection pcbs. */
	if (pcb != NULL) {
		pcb->callback_arg = arg;
	}
}

/**
 * @ingroup tcp_raw
 * Sets the callback function that will be called when new data
 * arrives. The callback function will be passed a NULL mbuf to
 * indicate that the remote host has closed the connection.  The mbuf
 * is the callback's whatever it returns (there is no refused-data
 * queue): it frees it, or keeps it and frees it later.  Return
 * ERR_ABRT only after tcp_abort().
 *
 * @param pcb tcp_pcb to set the recv callback
 * @param recv callback function to call for this pcb when data is received
 */
void tcp_recv(struct tcp_pcb *pcb, tcp_recv_fn recv)
{
	if (pcb != NULL) {
		pcb->recv = recv;
	}
}

/**
 * @ingroup tcp_raw
 * Specifies the callback function that should be called when data has
 * successfully been received (i.e., acknowledged) by the remote
 * host. The len argument passed to the callback function gives the
 * amount bytes that was acknowledged by the last acknowledgment.
 *
 * @param pcb tcp_pcb to set the sent callback
 * @param sent callback function to call for this pcb when data is successfully sent
 */
void tcp_sent(struct tcp_pcb *pcb, tcp_sent_fn sent)
{
	if (pcb != NULL) {
		pcb->sent = sent;
	}
}

/**
 * @ingroup tcp_raw
 * Used to specify the function that should be called when a fatal error
 * has occurred on the connection.
 *
 * If a connection is aborted because of an error, the application is
 * alerted of this event by the err callback. Errors that might abort a
 * connection are when there is a shortage of memory. The callback
 * function to be called is set using the tcp_err() function.
 *
 * @note The corresponding pcb is already freed when this callback is called!
 *
 * @param pcb tcp_pcb to set the err callback
 * @param err callback function to call for this pcb when a fatal error
 *        has occurred on the connection
 */
void tcp_err(struct tcp_pcb *pcb, tcp_err_fn err)
{
	if (pcb != NULL) {
		pcb->errf = err;
	}
}

/**
 * @ingroup tcp_raw
 * Used for specifying the function that should be called when a
 * LISTENing connection has been connected to another host.
 * It may be set before or after tcp_listen(); without one, each
 * connection is reset once its handshake completes.  The function and
 * the listener's tcp_arg() are read then, not when the SYN arrives.
 *
 * @param pcb tcp_pcb to set the accept callback
 * @param accept callback function to call for this pcb when LISTENing
 *        connection has been connected to another host
 */
void tcp_accept(struct tcp_pcb *pcb, tcp_accept_fn accept)
{
	if (pcb != NULL) {
		pcb->accept = accept;
	}
}

/**
 * @ingroup tcp_raw
 * Specifies the polling interval and the callback function that should
 * be called to poll the application. The interval is specified in
 * number of TCP coarse grained timer shots, which typically occurs
 * twice a second. An interval of 10 means that the application would
 * be polled every 5 seconds.
 *
 * When a connection is idle (i.e., no data is either transmitted or
 * received), dpIP will repeatedly poll the application by calling a
 * specified callback function. This can be used either as a watchdog
 * timer for killing connections that have stayed idle for too long, or
 * as a method of waiting for memory to become available. For instance,
 * if a call to tcp_write() has failed because memory wasn't available,
 * the application may use the polling functionality to call tcp_write()
 * again when the connection has been idle for a while.
 */
void tcp_poll(struct tcp_pcb *pcb, tcp_poll_fn poll, u8_t interval)
{

	DPIP_ERROR("tcp_poll: invalid pcb", pcb != NULL, return);

	pcb->poll = poll;
	pcb->pollinterval = interval;
}

/**
 * Purges a TCP PCB. Removes any buffered data and frees the buffer memory
 * (pcb->ooseq, pcb->unsent and pcb->unacked are freed).
 *
 * @param pcb tcp_pcb to purge. The pcb itself is not deallocated!
 */
void tcp_pcb_purge(struct tcp_pcb *pcb)
{
	DPIP_ERROR("tcp_pcb_purge: invalid pcb", pcb != NULL, return);

	if (pcb->state != CLOSED &&
	    pcb->state != TIME_WAIT && pcb->state != LISTEN) {

		DPIP_DEBUGF(TCP_DEBUG, ("tcp_pcb_purge\n"));

		if (pcb->unsent != NULL) {
			DPIP_DEBUGF(TCP_DEBUG,
				    ("tcp_pcb_purge: not all data sent\n"));
		}
		if (pcb->unacked != NULL) {
			DPIP_DEBUGF(TCP_DEBUG,
				    ("tcp_pcb_purge: data left on ->unacked\n"));
		}
		if (pcb->ooseq != NULL) {
			DPIP_DEBUGF(TCP_DEBUG,
				    ("tcp_pcb_purge: data left on ->ooseq\n"));
			tcp_free_ooseq(pcb);
		}

		/* Stop the retransmission timer as it will expect data on unacked
		   queue if it fires */
		pcb->rtime = -1;
		tcp_xmit_timer_stop(pcb);
		dpip_timer_stop(&pcb->pace_timer);

		tcp_segs_free(pcb->unsent);
		tcp_segs_free(pcb->unacked);
		pcb->unacked = pcb->unsent = NULL;
		pcb->unacked_tail = pcb->unsent_tail = NULL;
		pcb->unacked_bytes = pcb->sacked_bytes = 0;
		pcb->sacked_segs = pcb->rexmit_segs = 0;
	}
}

/**
 * Purges the PCB and removes it from a PCB list. Any delayed ACKs are sent first.
 *
 * @param pcblist PCB list to purge.
 * @param pcb tcp_pcb to purge. The pcb itself is NOT deallocated!
 */
void tcp_pcb_remove(tcp_pcb_list_t pcblist, struct tcp_pcb *pcb)
{
	DPIP_ASSERT("tcp_pcb_remove: invalid pcb", pcb != NULL);
	DPIP_ASSERT("tcp_pcb_remove: invalid pcblist", pcblist != NULL);

	TCP_RMV(pcblist, pcb);

	tcp_pcb_purge(pcb);

	/* if there is an outstanding delayed ACKs, send it */
	if ((pcb->state != TIME_WAIT) &&
	    (pcb->state != LISTEN) && (pcb->flags & TF_ACK_DELAY)) {
		tcp_ack_now(pcb);
		tcp_output(pcb);
	}

	if (pcb->state != LISTEN) {
		DPIP_ASSERT("unsent segments leaking", pcb->unsent == NULL);
		DPIP_ASSERT("unacked segments leaking", pcb->unacked == NULL);
		DPIP_ASSERT("ooseq segments leaking", pcb->ooseq == NULL);
	}

	pcb->state = CLOSED;
	/* reset the local port to prevent the pcb from being 'bound' */
	pcb->local_port = 0;

}

/**
 * Calculates a new initial sequence number for new connections.
 *
 * @return u32_t pseudo random sequence number
 */
u32_t tcp_next_iss(struct tcp_pcb *pcb)
{
	DPIP_ASSERT("tcp_next_iss: invalid pcb", pcb != NULL);
	DPIP_UNUSED_ARG(pcb);

	return DPIP_RAND();
}

/**
 * Calculates the effective send mss that can be used for a specific IP address
 * by calculating the minimum of DPIP_TCP_MSS and the mtu (if set) of the
 * target netif (if not NULL).
 */
u16_t
tcp_eff_send_mss_netif(u16_t sendmss, struct netif *outif,
		       const ip_addr_t *dest)
{
	u16_t mss_s;
	u16_t mtu;

	DPIP_ASSERT("tcp_eff_send_mss_netif: invalid dst_ip", dest != NULL);

	if (IP_IS_V6(dest)) {
		/* First look in destination cache, to see if there is a Path MTU. */
		mtu = nd6_get_destination_mtu(ip_2_ip6(dest), outif);
	} else {
		if (outif == NULL) {
			return sendmss;
		}
		mtu = outif->mtu;
	}

	if (mtu != 0) {
		u16_t offset;

		if (IP_IS_V6(dest)) {
			offset = IP6_HLEN + TCP_HLEN;
		} else {
			offset = IP_HLEN + TCP_HLEN;
		}

		mss_s = (mtu > offset) ? (u16_t) (mtu - offset) : 0;
		/* RFC 1122, chap 4.2.2.6:
		 * Eff.snd.MSS = min(SendMSS+20, MMS_S) - TCPhdrsize - IPoptionsize
		 * We correct for TCP options in tcp_write(), and don't support IP options.
		 */
		sendmss = (u16_t)RTE_MAX((unsigned)RTE_MIN(sendmss, mss_s), TCP_MIN_MSS);
	}
	return sendmss;
}

/** Helper function for tcp_netif_ip_addr_changed() that iterates a pcb list */
static void
tcp_netif_ip_addr_changed_pcblist(const ip_addr_t *old_addr,
				  tcp_pcb_list_t pcb_list)
{
	struct tcp_pcb *pcb, *next;
	unsigned removals;

	for (pcb = TAILQ_FIRST(pcb_list); pcb != NULL; pcb = next) {
		next = TAILQ_NEXT(pcb, next);
		if (ip_addr_eq(&pcb->local_ip, old_addr)) {
			removals = tcp_pcb_removals;
			tcp_abort(pcb);
			/* its err callback unlinked others, maybe next */
			if (tcp_pcb_removals - removals > 1)
				next = TAILQ_FIRST(pcb_list);
		}
	}
}

/** This function is called from netif.c when address is changed or netif is removed
 *
 * @param old_addr IP address of the netif before change
 * @param new_addr IP address of the netif after change or NULL if netif has been removed
 */
void
tcp_netif_ip_addr_changed(const ip_addr_t *old_addr, const ip_addr_t *new_addr)
{
	struct tcp_pcb *lpcb;

	if (!ip_addr_isany(old_addr)) {
		tcp_netif_ip_addr_changed_pcblist(old_addr, &tcp_active_pcbs);
		tcp_netif_ip_addr_changed_pcblist(old_addr, &tcp_bound_pcbs);

		if (!ip_addr_isany(new_addr)) {
			/* PCB bound to current local interface address? */
			TAILQ_FOREACH(lpcb, &tcp_listen_pcbs, next) {
				/* PCB bound to current local interface address? */
				if (ip_addr_eq(&lpcb->local_ip, old_addr)) {
					/* The PCB is listening to the old ipaddr and
					 * is set to listen to the new one instead */
					ip_addr_copy(lpcb->local_ip, *new_addr);
				}
			}
		}
	}
}

const char *tcp_debug_state_str(enum tcp_state s)
{
	return tcp_state_str[s];
}

/* Free all ooseq mbufs (and possibly reset SACK state) */
void tcp_free_ooseq(struct tcp_pcb *pcb)
{
	if (pcb->ooseq) {
		tcp_segs_free(pcb->ooseq);
		pcb->ooseq = NULL;
		pcb->ooseq_mbufs = 0;
		memset(pcb->rcv_sacks, 0, sizeof(pcb->rcv_sacks));
	}
}

/**
 * Print a tcp state for debugging purposes.
 *
 * @param s enum tcp_state to print
 */
void tcp_debug_print_state(enum tcp_state s)
{
	DPIP_DEBUGF(TCP_DEBUG, ("State: %s\n", tcp_state_str[s]));
}

/**
 * Check state consistency of the tcp_pcb lists.
 */
s16_t tcp_pcbs_sane(void)
{
	struct tcp_pcb *pcb;
	unsigned active = 0, tw = 0, half_open = 0;

	TAILQ_FOREACH(pcb, &tcp_active_pcbs, next) {
		DPIP_ASSERT("tcp_pcbs_sane: active pcb->state != CLOSED",
			    pcb->state != CLOSED);
		DPIP_ASSERT("tcp_pcbs_sane: active pcb->state != LISTEN",
			    pcb->state != LISTEN);
		DPIP_ASSERT("tcp_pcbs_sane: active pcb->state != TIME-WAIT",
			    pcb->state != TIME_WAIT);
		active++;
		half_open += pcb->state == SYN_RCVD;
	}
	if (half_open != tcp_half_open)
		return 0;
	TAILQ_FOREACH(pcb, &tcp_half_open_pcbs, half_open) {
		DPIP_ASSERT("tcp_pcbs_sane: half-open pcb->state == SYN_RCVD",
			    pcb->state == SYN_RCVD);
		half_open--;
	}
	if (half_open != 0)
		return 0;
	TAILQ_FOREACH(pcb, &tcp_tw_pcbs, next) {
		DPIP_ASSERT("tcp_pcbs_sane: tw pcb->state == TIME-WAIT",
			    pcb->state == TIME_WAIT);
		tw++;
	}
	/* every listed pcb is in its lookup table or counted out of it */
	if (tcp_active_hash != NULL &&
	    rte_hash_count(tcp_active_hash) + tcp_active_unhashed != active)
		return 0;
	if (tcp_tw_hash != NULL &&
	    rte_hash_count(tcp_tw_hash) + tcp_tw_unhashed != tw)
		return 0;
	return 1;
}
