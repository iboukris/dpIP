/* SPDX-License-Identifier: BSD-3-Clause */

/* RAW echo: a packet of the given IP protocol, IPv4 or IPv6, is sent back
   to its source with the same payload. */

#include "example.h"

static u8_t raw_echo_recv(void *arg, struct raw_pcb *pcb, struct rte_mbuf *p,
			  const ip_addr_t *addr)
{
	/* RAW delivers the IP header too, extension headers included: the
	   stack knows how long it all is while the callback runs */
	u16_t hlen = ip_current_header_tot_len(ip_current_input());

	(void)arg;
	if (rte_pktmbuf_adj(p, hlen) == NULL) {
		rte_pktmbuf_free(p);	/* a header longer than the first mbuf */
		return 1;
	}
	raw_sendto(pcb, p, addr);
	rte_pktmbuf_free(p);	/* ours either way: a send does not consume */
	return 1;
}

struct raw_pcb *setup_raw_echo_server(u8_t proto)
{
	struct raw_pcb *pcb = raw_new_ip_type(IPADDR_TYPE_ANY, proto);

	if (pcb == NULL)
		return NULL;
	if (raw_bind(pcb, IP_ANY_TYPE) != ERR_OK) {
		raw_remove(pcb);
		return NULL;
	}
	raw_recv(pcb, raw_echo_recv, NULL);
	return pcb;
}
