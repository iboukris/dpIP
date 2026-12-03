/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2025 Isaac Boukris
 *
 * IP fragmentation and reassembly on top of DPDK's librte_ip_frag.
 */

#ifndef DPIP_HDR_IP_FRAG_H
#define DPIP_HDR_IP_FRAG_H

#include "dpip/opt.h"
#include "dpip/err.h"
#include "dpip/ip4_addr.h"
#include "dpip/ip6_addr.h"

#include <rte_mbuf.h>

#ifdef __cplusplus
extern "C" {
#endif

struct netif;

/* Per-instance reassembly table; called by dpip_init(). */
int ip_frag_init(void);
/* Drop reassemblies that did not complete in time; cyclic timer.  The
   sender of one whose first fragment arrived gets ICMP time exceeded.
   ip_frag_expire() is its body, with the time to judge by. */
void ip_frag_tmr(void);
void ip_frag_expire(uint64_t now_cycles);
/* Drop every partial datagram. */
void ip_frag_flush(void);
/* Flush and free the table; called by dpip_fini(). */
void ip_frag_fini(void);

/* Reassembly.  p's data pointer is at the IP header and p is consumed.
   Returns the complete datagram (data at the IP header, header fields
   updated, IPv4 checksum valid, IPv6 fragment header removed) or NULL when
   the fragment was stored or dropped.  IPv6: the fragment extension header
   must directly follow the base header. */
struct rte_mbuf *ip4_reass(struct rte_mbuf *p);
struct rte_mbuf *ip6_reass(struct rte_mbuf *p);

/* Fragmentation on output.  p (data at the IP header, header complete)
   is split to netif->mtu (IPv6: to mtu, the path MTU) and every fragment
   goes through netif->output; the caller keeps ownership of p.  IPv4 with
   DF set: ERR_VAL. */
err_t ip4_frag_output(struct netif *netif, struct rte_mbuf *p,
		      const ip4_addr_t *dest);
err_t ip6_frag_output(struct netif *netif, struct rte_mbuf *p,
		      const ip6_addr_t *dest, u16_t mtu);

#ifdef __cplusplus
}
#endif
#endif /* DPIP_HDR_IP_FRAG_H */
