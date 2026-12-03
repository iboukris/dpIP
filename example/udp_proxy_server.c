/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 * Copyright (c) 2025 Hagit Levit
 */

#include "example.h"

#include <sys/queue.h>
#include <rte_cycles.h>

ip_addr_t udp_proxy_target;
int udp_proxy_target_port;

/* One flow per client datagram, freed when the reply is relayed.  A reply
   that never comes would leak it, so flows also expire by age and count. */
#define UDP_PROXY_FLOW_TIMEOUT_MS 2000
#define UDP_PROXY_MAX_FLOWS       1024

struct udp_proxy_flow {
	struct udp_pcb *fwd_pcb;
	ip_addr_t client_addr;
	u16_t client_port;
	struct udp_pcb *proxy_pcb;
	uint64_t created;
	TAILQ_ENTRY(udp_proxy_flow) link;	/* oldest first */
};

static TAILQ_HEAD(, udp_proxy_flow) udp_proxy_flows = TAILQ_HEAD_INITIALIZER(udp_proxy_flows);
static unsigned udp_proxy_nflows;

static void udp_proxy_flow_free(struct udp_proxy_flow *flow)
{
	if (flow->fwd_pcb) {
		udp_remove(flow->fwd_pcb);
	}
	TAILQ_REMOVE(&udp_proxy_flows, flow, link);
	udp_proxy_nflows--;
	free(flow);
}

static void udp_proxy_expire(void)
{
	uint64_t now = rte_get_timer_cycles();
	uint64_t max_age = rte_get_timer_hz() / 1000 * UDP_PROXY_FLOW_TIMEOUT_MS;
	struct udp_proxy_flow *flow;

	while ((flow = TAILQ_FIRST(&udp_proxy_flows)) != NULL &&
	       (udp_proxy_nflows >= UDP_PROXY_MAX_FLOWS || now - flow->created > max_age))
		udp_proxy_flow_free(flow);
}

static void udp_proxy_fwd_recv(void *arg, struct udp_pcb *pcb
			       __attribute__((unused)),
			       struct rte_mbuf *p, const ip_addr_t *addr
			       __attribute__((unused)),
			       u16_t port
			       __attribute__((unused)))
{
	struct udp_proxy_flow *flow = arg;

	if (!p) {
		/* ICMP error about the target: the flow is over */
		udp_proxy_flow_free(flow);
		return;
	}

	err_t err = udp_sendto(flow->proxy_pcb, p, &flow->client_addr,
			       flow->client_port);
	if (err != ERR_OK) {
		fprintf(stdout, "udp_proxy: failed to send to client: %d\n",
			err);
	}
	rte_pktmbuf_free(p);	/* ours either way: a send does not consume */

	udp_proxy_flow_free(flow);
}

static void udp_proxy_recv(void *arg, struct udp_pcb *pcb, struct rte_mbuf *p,
			   const ip_addr_t *addr, u16_t port)
{
	(void)arg;

	if (!p) {
		return;
	}

	udp_proxy_expire();

	struct udp_proxy_flow *flow = calloc(1, sizeof(*flow));
	if (!flow) {
		rte_pktmbuf_free(p);
		return;
	}

	flow->client_addr = *addr;
	flow->client_port = port;
	flow->proxy_pcb = pcb;
	flow->created = rte_get_timer_cycles();
	TAILQ_INSERT_TAIL(&udp_proxy_flows, flow, link);
	udp_proxy_nflows++;

	flow->fwd_pcb = udp_new_ip_type(IP_GET_TYPE(&udp_proxy_target));
	if (!flow->fwd_pcb) {
		fprintf(stdout, "udp_proxy: failed to create fwd pcb\n");
		rte_pktmbuf_free(p);
		udp_proxy_flow_free(flow);
		return;
	}

	/* connected: only the target's reply is taken, and an ICMP error
	   about the request reaches the flow (a NULL mbuf) */
	if (udp_connect(flow->fwd_pcb, &udp_proxy_target, udp_proxy_target_port) != ERR_OK) {
		rte_pktmbuf_free(p);
		udp_proxy_flow_free(flow);
		return;
	}
	udp_recv(flow->fwd_pcb, udp_proxy_fwd_recv, flow);

	/* a reassembled datagram is an mbuf chain; copy all of it */
	struct rte_mbuf *q = pbuf_clone(p);
	if (!q) {
		fprintf(stdout, "udp_proxy: failed to alloc mbuf\n");
		rte_pktmbuf_free(p);
		udp_proxy_flow_free(flow);
		return;
	}

	err_t err = udp_send(flow->fwd_pcb, q);
	rte_pktmbuf_free(q);
	rte_pktmbuf_free(p);
	if (err != ERR_OK) {
		fprintf(stdout, "udp_proxy: failed to send to target: %d\n",
			err);
		udp_proxy_flow_free(flow);
	}
}

void teardown_udp_proxy_server(void)
{
	struct udp_proxy_flow *flow;

	while ((flow = TAILQ_FIRST(&udp_proxy_flows)) != NULL)
		udp_proxy_flow_free(flow);
}

struct udp_pcb *setup_udp_proxy_server(int udp_proxy_port,
				       ip_addr_t udp_proxy_target_val,
				       int udp_proxy_target_port_val)
{
	struct udp_pcb *prox_upcb;

	prox_upcb = udp_new();
	if (prox_upcb == NULL)
		return NULL;
	if (udp_bind(prox_upcb, IP_ANY_TYPE, udp_proxy_port) != ERR_OK) {
		udp_remove(prox_upcb);
		return NULL;
	}
	udp_recv(prox_upcb, udp_proxy_recv, NULL);

	udp_proxy_target = udp_proxy_target_val;
	udp_proxy_target_port = udp_proxy_target_port_val;

	fprintf(stdout, "UDP proxy started on port %d -> %s:%d\n",
		udp_proxy_port, ipaddr_ntoa(&udp_proxy_target),
		udp_proxy_target_port);

	return prox_upcb;
}
