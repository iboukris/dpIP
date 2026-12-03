/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 * Copyright (c) 2025 Hagit Levit
 */

#include "example.h"

/* Bytes received but not yet echoed that a connection may hold beyond its
   receive window.  Past it the window reopens only as data moves into the
   send buffer, so a client that sends without reading is slowed down
   instead of filling the mbuf pool every connection shares. */
#define ECHO_MAX_PENDING (1024 * 1024)

struct echo_state {
	struct rte_mbuf *head, *tail;	/* segments not yet written */
	u32_t pending;			/* bytes in them */
	u32_t owed;			/* of those, not yet given back to the window */
	bool eof;			/* the client sent FIN */
};

/* Reopen the window for owed bytes while what is held stays under the cap */
static void echo_credit(struct tcp_pcb *pcb, struct echo_state *st)
{
	u32_t held = st->pending - st->owed;	/* window already reopened */
	u32_t give;

	if (held >= ECHO_MAX_PENDING)
		return;
	give = RTE_MIN(st->owed, ECHO_MAX_PENDING - held);
	st->owed -= give;
	tcp_recved(pcb, give);
}

static void echo_free_state(struct echo_state *st)
{
	rte_pktmbuf_free(st->head);
	free(st);
}

/* Write what fits into the send buffer. */
static void echo_write(struct tcp_pcb *pcb, struct echo_state *st)
{
	while (st->head != NULL) {
		struct rte_mbuf *m = st->head;
		u16_t n = RTE_MIN(rte_pktmbuf_data_len(m), tcp_sndbuf(pcb));

		if (rte_pktmbuf_data_len(m) == 0) {
			/* an empty segment (the stack trimmed it): skip it */
		} else if (n == 0 || tcp_write(pcb, rte_pktmbuf_mtod(m, void *), n,
					       TCP_WRITE_FLAG_COPY) != ERR_OK) {
			break;	/* the sent callback resumes, or the poll timer */
		}
		st->pending -= n;
		/* owed bytes are the newest; written ones are owed no more */
		if (st->owed > st->pending) {
			tcp_recved(pcb, st->owed - st->pending);
			st->owed = st->pending;
		}
		if (n < rte_pktmbuf_data_len(m)) {
			rte_pktmbuf_adj(m, n);
			break;
		}
		st->head = m->next;
		m->next = NULL;
		rte_pktmbuf_free_seg(m);
	}
	if (st->head == NULL)
		st->tail = NULL;
	echo_credit(pcb, st);
	tcp_output(pcb);
}

/* Write, and close once the client is done and everything is written. */
static err_t echo_flush(struct tcp_pcb *pcb, struct echo_state *st)
{
	echo_write(pcb, st);
	if (st->eof && st->head == NULL) {
		tcp_arg(pcb, NULL);
		tcp_recv(pcb, NULL);
		tcp_sent(pcb, NULL);
		tcp_err(pcb, NULL);
		echo_free_state(st);
		return tcp_close(pcb);
	}
	return ERR_OK;
}

static err_t echo_sent(void *arg, struct tcp_pcb *pcb, u32_t len)
{
	(void)len;
	return arg ? echo_flush(pcb, arg) : ERR_OK;
}

/* A write that failed with nothing in flight (no mbufs or control blocks)
   gets no sent callback: the poll timer retries.  Only the write: the sent
   callback for it closes, and nothing may close the pcb from here (the
   timer uses it afterwards). */
static err_t echo_poll(void *arg, struct tcp_pcb *pcb)
{
	struct echo_state *st = arg;

	if (st != NULL && st->head != NULL)
		echo_write(pcb, st);
	return ERR_OK;
}

static err_t echo_recv(void *arg, struct tcp_pcb *pcb, struct rte_mbuf *p, err_t err)
{
	struct echo_state *st = arg;
	struct rte_mbuf *seg;

	(void)err;
	if (p == NULL) {
		st->eof = true;
		return echo_flush(pcb, st);
	}
	/* queue each segment of the chain on its own */
	if (st->tail)
		st->tail->next = p;
	else
		st->head = p;
	for (seg = p; seg != NULL; seg = seg->next) {
		st->pending += rte_pktmbuf_data_len(seg);
		st->owed += rte_pktmbuf_data_len(seg);
		st->tail = seg;
	}
	echo_credit(pcb, st);
	return echo_flush(pcb, st);
}

static void echo_error(void *arg, err_t err)
{
	/* the pcb is gone already */
	fprintf(stdout, "echo: connection error %d\n", err);
	if (arg)
		echo_free_state(arg);
}

static err_t echo_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
	struct echo_state *st;

	(void)arg;
	if (err != ERR_OK || pcb == NULL)
		return ERR_VAL;
	st = calloc(1, sizeof(*st));
	if (st == NULL) {
		tcp_abort(pcb);
		return ERR_ABRT;
	}
	tcp_arg(pcb, st);
	tcp_recv(pcb, echo_recv);
	tcp_sent(pcb, echo_sent);
	tcp_err(pcb, echo_error);
	tcp_poll(pcb, echo_poll, 1);	/* every 500 ms */
	return ERR_OK;
}

struct tcp_pcb *setup_tcp_echo_server(int port)
{
	struct tcp_pcb *pcb = tcp_new();

	if (pcb == NULL)
		return NULL;
	if (tcp_bind(pcb, IP_ANY_TYPE, port) != ERR_OK ||
	    tcp_listen(pcb) != ERR_OK) {
		tcp_close(pcb);
		return NULL;
	}
	/* inherited by every connection; a client that vanished is found
	   after two minutes instead of holding its mbufs for good */
	tcp_nagle_disable(pcb);
	tcp_set_keepalive(pcb, 60 * 1000, 20 * 1000, 3);
	tcp_accept(pcb, echo_accept);
	return pcb;
}
