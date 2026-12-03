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

#include <rte_ip.h>

#include "dpip/opt.h"

#include "dpip/inet_chksum.h"
#include "dpip/ip_addr.h"

#define FOLD_U32T(u) (((u) >> 16) + ((u) & 0xffffUL))

/* after a segment of odd length the next one's bytes sit swapped */
static u32_t
chain_sum(const struct rte_mbuf *q)
{
	u32_t acc = 0;
	int swapped = 0;

	for (; q != NULL; q = q->next) {
		acc = FOLD_U32T(acc + rte_raw_cksum(rte_pktmbuf_mtod(q, const void *),
						    rte_pktmbuf_data_len(q)));
		if (rte_pktmbuf_data_len(q) & 1) {
			swapped = !swapped;
			acc = rte_bswap16(acc);
		}
	}
	return swapped ? rte_bswap16(acc) : acc;
}

static u16_t
pseudo_sum(const struct rte_mbuf *p, u8_t proto, u16_t proto_len,
	   const void *src, const void *dest, size_t alen)
{
	u32_t acc = chain_sum(p) + rte_raw_cksum(src, alen) + rte_raw_cksum(dest, alen) +
		    rte_cpu_to_be_16(proto) + rte_cpu_to_be_16(proto_len);

	acc = FOLD_U32T(acc);
	return (u16_t)~FOLD_U32T(acc);
}

/* inet_chksum_pseudo:
 *
 * Calculates the IPv4 pseudo Internet checksum used by TCP and UDP for a mbuf chain.
 * IP addresses are expected to be in network byte order.
 *
 * @param p chain of mbufs over that a checksum should be calculated (ip data part)
 * @param src source ip address (used for checksum of pseudo header)
 * @param dst destination ip address (used for checksum of pseudo header)
 * @param proto ip protocol (used for checksum of pseudo header)
 * @param proto_len length of the ip data part (used for checksum of pseudo header)
 * @return checksum (as u16_t) to be saved directly in the protocol header
 */
u16_t
inet_chksum_pseudo(struct rte_mbuf *p, u8_t proto, u16_t proto_len,
		   const ip4_addr_t *src, const ip4_addr_t *dest)
{
	return pseudo_sum(p, proto, proto_len, &src->addr, &dest->addr, 4);
}

/**
 * Calculates the checksum with IPv6 pseudo header used by TCP and UDP for a mbuf chain.
 * IPv6 addresses are expected to be in network byte order.
 *
 * @param p chain of mbufs over that a checksum should be calculated (ip data part)
 * @param proto ipv6 protocol/next header (used for checksum of pseudo header)
 * @param proto_len length of the ipv6 payload (used for checksum of pseudo header)
 * @param src source ipv6 address (used for checksum of pseudo header)
 * @param dest destination ipv6 address (used for checksum of pseudo header)
 * @return checksum (as u16_t) to be saved directly in the protocol header
 */
u16_t
ip6_chksum_pseudo(struct rte_mbuf *p, u8_t proto, u16_t proto_len,
		  const ip6_addr_t *src, const ip6_addr_t *dest)
{
	return pseudo_sum(p, proto, proto_len, src->addr, dest->addr, 16);
}

/* ip_chksum_pseudo:
 *
 * Calculates the IPv4 or IPv6 pseudo Internet checksum used by TCP and UDP for a mbuf chain.
 * IP addresses are expected to be in network byte order.
 *
 * @param p chain of mbufs over that a checksum should be calculated (ip data part)
 * @param src source ip address (used for checksum of pseudo header)
 * @param dst destination ip address (used for checksum of pseudo header)
 * @param proto ip protocol (used for checksum of pseudo header)
 * @param proto_len length of the ip data part (used for checksum of pseudo header)
 * @return checksum (as u16_t) to be saved directly in the protocol header
 */
u16_t
ip_chksum_pseudo(struct rte_mbuf *p, u8_t proto, u16_t proto_len,
		 const ip_addr_t *src, const ip_addr_t *dest)
{
	if (IP_IS_V6(dest)) {
		return ip6_chksum_pseudo(p, proto, proto_len, ip_2_ip6(src),
					 ip_2_ip6(dest));
	} else {
		return inet_chksum_pseudo(p, proto, proto_len, ip_2_ip4(src),
					  ip_2_ip4(dest));
	}
}

/* inet_chksum:
 *
 * Calculates the Internet checksum over a portion of memory. Used primarily for IP
 * and ICMP.
 *
 * @param dataptr start of the buffer to calculate the checksum (no alignment needed)
 * @param len length of the buffer to calculate the checksum
 * @return checksum (as u16_t) to be saved directly in the protocol header
 */

u16_t inet_chksum(const void *dataptr, u16_t len)
{
	uint16_t cksum;

	cksum = rte_raw_cksum(dataptr, len);

	return (uint16_t) ~ cksum;
}

/**
 * Calculate a checksum over a chain of mbufs (without pseudo-header, much like
 * inet_chksum only mbufs are used).
 *
 * @param p mbuf chain over that the checksum should be calculated
 * @return checksum (as u16_t) to be saved directly in the protocol header
 */
u16_t inet_chksum_pbuf(struct rte_mbuf *p)
{
	return (u16_t)~chain_sum(p);
}
