/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 * Copyright (c) 2025 Hagit Levit
 */

#include "example.h"

static ip_addr_t proxy_target;
static u16_t proxy_target_port;

/*
 * One client connection relayed to one backend connection.  Leg 0 is the
 * client, leg 1 the backend.  What arrives on a leg waits in its queue
 * until the other leg's send buffer takes it, and only then is the
 * arriving leg's window reopened: a slow side slows the other down instead
 * of piling up mbufs.
 *
 * A leg's pcb is forgotten (callbacks detached, pointer cleared) once it
 * has both received the peer's FIN and sent ours: it goes through LAST-ACK
 * or TIME-WAIT on its own and the stack frees it there (an err callback
 * left attached would hear ERR_CLSD).  After an error the stack has freed
 * it already.  The state goes with the last leg.
 */
struct proxy_conn {
	struct tcp_pcb *pcb[2];
	struct rte_mbuf *head[2], *tail[2];	/* from leg i, for leg !i */
	bool eof[2];		/* FIN received on leg i */
	bool shut[2];		/* our FIN queued on leg i */
	bool connected;		/* the backend leg is up */
};

static void proxy_free(struct proxy_conn *c)
{
	rte_pktmbuf_free(c->head[0]);
	rte_pktmbuf_free(c->head[1]);
	free(c);
}

static void proxy_detach(struct proxy_conn *c, int i)
{
	struct tcp_pcb *pcb = c->pcb[i];

	tcp_arg(pcb, NULL);
	tcp_recv(pcb, NULL);
	tcp_sent(pcb, NULL);
	tcp_err(pcb, NULL);
	c->pcb[i] = NULL;
}

/* Forget legs that are done both ways; true when the state is gone too. */
static bool proxy_reap(struct proxy_conn *c)
{
	int i;

	for (i = 0; i < 2; i++)
		if (c->pcb[i] != NULL && c->eof[i] && c->shut[i])
			proxy_detach(c, i);
	if (c->pcb[0] == NULL && c->pcb[1] == NULL) {
		proxy_free(c);
		return true;
	}
	return false;
}

/* Move what leg i received into leg !i; pass its FIN on once drained.
   True when the connection state is gone. */
static bool proxy_flush(struct proxy_conn *c, int i)
{
	struct tcp_pcb *src = c->pcb[i], *dst = c->pcb[!i];

	if (dst == NULL || !c->connected)
		return false;
	while (c->head[i] != NULL) {
		struct rte_mbuf *m = c->head[i];
		u16_t n = RTE_MIN(rte_pktmbuf_data_len(m), tcp_sndbuf(dst));

		if (rte_pktmbuf_data_len(m) == 0) {
			/* an empty segment (the stack trimmed it): skip it */
		} else if (n == 0 || tcp_write(dst, rte_pktmbuf_mtod(m, void *), n,
					       TCP_WRITE_FLAG_COPY) != ERR_OK) {
			break;	/* dst's sent callback resumes, or its poll timer */
		}
		if (src != NULL)
			tcp_recved(src, n);
		if (n < rte_pktmbuf_data_len(m)) {
			rte_pktmbuf_adj(m, n);
			break;
		}
		c->head[i] = m->next;
		m->next = NULL;
		rte_pktmbuf_free_seg(m);
	}
	if (c->head[i] == NULL) {
		c->tail[i] = NULL;
		if (c->eof[i] && !c->shut[!i] && tcp_shutdown(dst, 0, 1) == ERR_OK)
			c->shut[!i] = true;
	}
	tcp_output(dst);
	return proxy_reap(c);
}

/* The leg a callback is about: the client's pcb is leg 0. */
static int proxy_leg(const struct proxy_conn *c, const struct tcp_pcb *pcb)
{
	return pcb == c->pcb[1];
}

static err_t proxy_recv(void *arg, struct tcp_pcb *pcb, struct rte_mbuf *p, err_t err)
{
	struct proxy_conn *c = arg;
	int i = proxy_leg(c, pcb);

	(void)err;
	if (p == NULL) {
		c->eof[i] = true;
	} else {
		if (c->tail[i] != NULL)
			c->tail[i]->next = p;
		else
			c->head[i] = p;
		for (c->tail[i] = p; c->tail[i]->next != NULL;)
			c->tail[i] = c->tail[i]->next;
	}
	proxy_flush(c, i);
	return ERR_OK;
}

static err_t proxy_sent(void *arg, struct tcp_pcb *pcb, u32_t len)
{
	struct proxy_conn *c = arg;

	(void)len;
	/* room on this leg for what the other one received */
	proxy_flush(c, !proxy_leg(c, pcb));
	return ERR_OK;
}

/* A write that failed with nothing in flight (no mbufs or control blocks)
   gets no sent callback: the leg's poll timer retries what waits for it. */
static err_t proxy_poll(void *arg, struct tcp_pcb *pcb)
{
	struct proxy_conn *c = arg;

	if (c != NULL && c->head[!proxy_leg(c, pcb)] != NULL)
		proxy_flush(c, !proxy_leg(c, pcb));
	return ERR_OK;
}

/* Leg i failed and the stack freed its pcb: the other leg goes too. */
static void proxy_error(struct proxy_conn *c, int i, err_t err)
{
	struct tcp_pcb *other = c->pcb[!i];

	fprintf(stdout, "proxy: %s leg error %d\n", i ? "backend" : "client", err);
	c->pcb[i] = NULL;
	if (other != NULL) {
		proxy_detach(c, !i);
		tcp_abort(other);
	}
	proxy_free(c);
}

static void proxy_error_client(void *arg, err_t err)
{
	proxy_error(arg, 0, err);
}

static void proxy_error_backend(void *arg, err_t err)
{
	proxy_error(arg, 1, err);
}

static err_t proxy_connected(void *arg, struct tcp_pcb *pcb, err_t err)
{
	struct proxy_conn *c = arg;

	(void)err;
	c->connected = true;
	tcp_recv(pcb, proxy_recv);
	tcp_sent(pcb, proxy_sent);
	tcp_poll(pcb, proxy_poll, 1);	/* every 500 ms */
	/* what the client sent meanwhile, its FIN included */
	proxy_flush(c, 0);
	return ERR_OK;
}

static void set_sock_opt(struct tcp_pcb *pcb)
{
	tcp_nagle_disable(pcb);
	tcp_set_keepalive(pcb, 60 * 1000, 60 * 1000, 1);
}

static err_t proxy_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
	struct proxy_conn *c;
	struct tcp_pcb *backend;

	(void)arg;
	if (err != ERR_OK || pcb == NULL)
		return ERR_VAL;
	c = calloc(1, sizeof(*c));
	backend = tcp_new_ip_type(IP_GET_TYPE(&proxy_target));
	if (c == NULL || backend == NULL)
		goto fail;
	c->pcb[0] = pcb;
	c->pcb[1] = backend;
	tcp_arg(pcb, c);
	tcp_recv(pcb, proxy_recv);
	tcp_sent(pcb, proxy_sent);
	tcp_err(pcb, proxy_error_client);
	tcp_poll(pcb, proxy_poll, 1);
	tcp_arg(backend, c);
	tcp_err(backend, proxy_error_backend);
	set_sock_opt(backend);
	if (tcp_connect(backend, &proxy_target, proxy_target_port,
			proxy_connected) != ERR_OK)
		goto fail;
	return ERR_OK;
fail:
	/* out of memory or no route: nothing to relay to */
	if (backend != NULL) {
		tcp_err(backend, NULL);
		tcp_close(backend);
	}
	free(c);
	tcp_arg(pcb, NULL);
	tcp_err(pcb, NULL);
	tcp_abort(pcb);
	return ERR_ABRT;
}

struct tcp_pcb *setup_tcp_proxy_server(int port, ip_addr_t target, int target_port)
{
	struct tcp_pcb *pcb = tcp_new();

	if (pcb == NULL)
		return NULL;
	if (tcp_bind(pcb, IP_ANY_TYPE, port) != ERR_OK ||
	    tcp_listen(pcb) != ERR_OK) {
		tcp_close(pcb);
		return NULL;
	}
	proxy_target = target;
	proxy_target_port = (u16_t)target_port;
	set_sock_opt(pcb);	/* inherited by every client connection */
	tcp_accept(pcb, proxy_accept);
	return pcb;
}
