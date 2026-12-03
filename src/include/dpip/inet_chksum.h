/**
 * @file
 * IP checksum calculation functions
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
#ifndef DPIP_HDR_INET_CHKSUM_H
#define DPIP_HDR_INET_CHKSUM_H

#include "dpip/opt.h"

#include "dpip/pbuf.h"
#include "dpip/ip_addr.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A device's verdict on a received packet's checksum (RX offload). */
enum dpip_rx_cksum {
	DPIP_RX_CKSUM_UNKNOWN,	/* not checked: verify in software */
	DPIP_RX_CKSUM_GOOD,
	DPIP_RX_CKSUM_BAD,
};

/* A device that parses tunnels (packet_type names one) reports the inner
   headers' checksums in RX_IP/L4_CKSUM_*: not the headers the stack is
   looking at, which it then sums itself.  Of those the device says only
   RTE_MBUF_F_RX_OUTER_IP_CKSUM_BAD, "the outermost IP header". */
static inline enum dpip_rx_cksum dpip_rx_ip_cksum(const struct rte_mbuf *p)
{
	if (p->ol_flags & RTE_MBUF_F_RX_OUTER_IP_CKSUM_BAD)
		return DPIP_RX_CKSUM_BAD;
	if (p->packet_type & RTE_PTYPE_TUNNEL_MASK)
		return DPIP_RX_CKSUM_UNKNOWN;
	switch (p->ol_flags & RTE_MBUF_F_RX_IP_CKSUM_MASK) {
	case RTE_MBUF_F_RX_IP_CKSUM_GOOD:
		return DPIP_RX_CKSUM_GOOD;
	case RTE_MBUF_F_RX_IP_CKSUM_BAD:
		return DPIP_RX_CKSUM_BAD;
	default:
		return DPIP_RX_CKSUM_UNKNOWN;
	}
}

static inline enum dpip_rx_cksum dpip_rx_l4_cksum(const struct rte_mbuf *p)
{
	if (p->packet_type & RTE_PTYPE_TUNNEL_MASK)
		return DPIP_RX_CKSUM_UNKNOWN;
	switch (p->ol_flags & RTE_MBUF_F_RX_L4_CKSUM_MASK) {
	case RTE_MBUF_F_RX_L4_CKSUM_GOOD:
	case RTE_MBUF_F_RX_L4_CKSUM_NONE:	/* data verified, field not filled */
		return DPIP_RX_CKSUM_GOOD;
	case RTE_MBUF_F_RX_L4_CKSUM_BAD:
		return DPIP_RX_CKSUM_BAD;
	default:
		return DPIP_RX_CKSUM_UNKNOWN;
	}
}

u16_t inet_chksum(const void *dataptr, u16_t len);
u16_t inet_chksum_pbuf(struct rte_mbuf *p);

u16_t inet_chksum_pseudo(struct rte_mbuf *p, u8_t proto, u16_t proto_len,
			 const ip4_addr_t * src, const ip4_addr_t * dest);

u16_t ip6_chksum_pseudo(struct rte_mbuf *p, u8_t proto, u16_t proto_len,
			const ip6_addr_t * src, const ip6_addr_t * dest);

u16_t ip_chksum_pseudo(struct rte_mbuf *p, u8_t proto, u16_t proto_len,
		       const ip_addr_t * src, const ip_addr_t * dest);

#ifdef __cplusplus
}
#endif
#endif				/* DPIP_HDR_INET_CHKSUM_H */
