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
#include "dpip/ip_addr.h"
#include "dpip/ip.h"
#include "dpip/priv/tcp_priv.h"
#include "dpip/udp.h"
#include "dpip/prot/ip.h"
#include "dpip/prot/ip6.h"
#include "dpip/inet_chksum.h"

#include <rte_cycles.h>
#include <rte_ip.h>
#include <rte_tcp.h>
#include <rte_udp.h>
#include <stddef.h>
#include <string.h>

const ip_addr_t ip_addr_any_type = IPADDR_ANY_TYPE_INIT;

static __thread int forwarding;
static __thread const struct ip_data *current_input;

const struct ip_data *ip_current_input(void)
{
	return current_input;
}

void ip_set_current_input(const struct ip_data *ipd)
{
	current_input = ipd;
}

void ip_set_forwarding(int on)
{
	forwarding = on;
}

int ip_forwarding(void)
{
	return forwarding;
}

static __thread unsigned icmp_error_rate, icmp_error_tokens;	/* set in ip_init */
static __thread uint64_t icmp_error_last;

void ip_icmp_error_rate_set(unsigned per_second)
{
	icmp_error_rate = icmp_error_tokens = per_second;
	icmp_error_last = rte_get_timer_cycles();
}

int ip_icmp_error_allowed(void)
{
	uint64_t now = rte_get_timer_cycles(), hz = rte_get_timer_hz();

	if (icmp_error_rate == 0)
		return 1;
	if (now - icmp_error_last >= hz / icmp_error_rate) {
		uint64_t refill = (now - icmp_error_last) * icmp_error_rate / hz;

		icmp_error_tokens = (unsigned)RTE_MIN((uint64_t)icmp_error_rate,
						      icmp_error_tokens + refill);
		icmp_error_last = now;
	}
	if (icmp_error_tokens == 0)
		return 0;
	icmp_error_tokens--;
	return 1;
}

void ip_init(void)
{
	forwarding = 0;
	ip_icmp_error_rate_set(ICMP_ERROR_RATE);
}

void ip_tx_cksum_l4(struct netif *netif, struct rte_mbuf *p, u8_t proto, u16_t l4_len)
{
	p->ol_flags &= ~RTE_MBUF_F_TX_L4_MASK;
	if (proto == IP_PROTO_TCP &&
	    !NETIF_CHECKSUM_ENABLED(netif, NETIF_CHECKSUM_GEN_TCP))
		p->ol_flags |= RTE_MBUF_F_TX_TCP_CKSUM;
	else if (proto == IP_PROTO_UDP &&
		 !NETIF_CHECKSUM_ENABLED(netif, NETIF_CHECKSUM_GEN_UDP))
		p->ol_flags |= RTE_MBUF_F_TX_UDP_CKSUM;
	else
		return;
	p->l4_len = l4_len;
}

void ip_forward_cksum_l4(struct rte_mbuf *p, u16_t hlen, int v6, u8_t proto)
{
	const void *l4h = rte_pktmbuf_mtod_offset(p, const void *, hlen);
	u16_t len = rte_pktmbuf_data_len(p) - hlen;

	if ((p->ol_flags & RTE_MBUF_F_RX_L4_CKSUM_MASK) != RTE_MBUF_F_RX_L4_CKSUM_NONE)
		return;
	if (proto == IP_PROTO_TCP) {
		if (len < TCP_HLEN || TCPH_HDRLEN_BYTES((const struct tcp_hdr *)l4h) < TCP_HLEN)
			return;
		p->l4_len = TCPH_HDRLEN_BYTES((const struct tcp_hdr *)l4h);
		p->ol_flags |= RTE_MBUF_F_TX_TCP_CKSUM;
	} else if (proto == IP_PROTO_UDP) {
		/* the TAP PMD says "none" of an IPv4 datagram sent without a
		   UDP checksum as well */
		if (len < UDP_HLEN || (!v6 && ((const struct udp_hdr *)l4h)->chksum == 0))
			return;
		p->l4_len = UDP_HLEN;
		p->ol_flags |= RTE_MBUF_F_TX_UDP_CKSUM;
	}
}

void ip_tx_cksum_prepare(struct netif *netif, struct rte_mbuf *p, u16_t hlen,
			 int v6, int fragmenting)
{
	uint64_t l4 = p->ol_flags & RTE_MBUF_F_TX_L4_MASK;
	void *iph = rte_pktmbuf_mtod(p, void *);
	rte_be16_t *cksum;

	p->ol_flags &= ~(RTE_MBUF_F_TX_IPV4 | RTE_MBUF_F_TX_IPV6 |
			 RTE_MBUF_F_TX_IP_CKSUM | RTE_MBUF_F_TX_L4_MASK);
	p->l3_len = hlen;
	/* fragments get their own headers, each summed as it is made */
	if (!v6 && !fragmenting &&
	    !NETIF_CHECKSUM_ENABLED(netif, NETIF_CHECKSUM_GEN_IP))
		p->ol_flags |= RTE_MBUF_F_TX_IPV4 | RTE_MBUF_F_TX_IP_CKSUM;
	if (l4 == 0)
		return;
	/* headers split: no device takes that; and a forwarded packet's mark
	   (ip_forward_cksum_l4) is not from a transport that asked the netif */
	if (rte_pktmbuf_data_len(p) < hlen + p->l4_len ||
	    NETIF_CHECKSUM_ENABLED(netif, l4 == RTE_MBUF_F_TX_TCP_CKSUM ?
				   NETIF_CHECKSUM_GEN_TCP : NETIF_CHECKSUM_GEN_UDP))
		fragmenting = 1;
	cksum = (rte_be16_t *)((u8_t *)iph + hlen +
			       (l4 == RTE_MBUF_F_TX_TCP_CKSUM ?
				offsetof(struct rte_tcp_hdr, cksum) :
				offsetof(struct rte_udp_hdr, dgram_cksum)));
	if (fragmenting) {
		/* ours, not rte_ipv4/6_udptcp_cksum_mbuf(): DPDK 24.11 drops
		   carries at a segment boundary of odd offset */
		u8_t proto = l4 == RTE_MBUF_F_TX_TCP_CKSUM ? IP_PROTO_TCP : IP_PROTO_UDP;
		ip_addr_t src, dst;
		u16_t c;

		if (v6) {
			ip_addr_copy_from_ip6_packed(src, IP6HDR_SRC((struct dpip_ip6_hdr *)iph));
			ip_addr_copy_from_ip6_packed(dst, IP6HDR_DEST((struct dpip_ip6_hdr *)iph));
		} else {
			ip_addr_set_ip4_u32_val(src, ((struct rte_ipv4_hdr *)iph)->src_addr);
			ip_addr_set_ip4_u32_val(dst, ((struct rte_ipv4_hdr *)iph)->dst_addr);
		}
		*cksum = 0;
		rte_pktmbuf_adj(p, hlen);
		c = ip_chksum_pseudo(p, proto, (u16_t)rte_pktmbuf_pkt_len(p), &src, &dst);
		rte_pktmbuf_prepend(p, hlen);
		*cksum = (proto == IP_PROTO_UDP && c == 0) ? 0xffff : c;
		return;
	}
	p->ol_flags |= l4 | (v6 ? RTE_MBUF_F_TX_IPV6 : RTE_MBUF_F_TX_IPV4);
	*cksum = v6 ? rte_ipv6_phdr_cksum(iph, p->ol_flags) :
		      rte_ipv4_phdr_cksum(iph, p->ol_flags);
}

void ip_icmp_unreach(const ip_addr_t *local, u16_t local_port,
		     const ip_addr_t *remote, u16_t remote_port, u8_t proto,
		     u32_t seq, int hard)
{
	if (proto == IP_PROTO_TCP)
		tcp_icmp_unreach(local, local_port, remote, remote_port, seq, hard);
	else if (proto == IP_PROTO_UDP)
		udp_icmp_unreach(local, local_port, remote, remote_port);
}

/**
 * @ingroup ipaddr
 * Convert numeric IP address (both versions) into ASCII representation.
 * returns ptr to static buffer; not reentrant!
 *
 * @param addr ip address in network order to convert
 * @return pointer to a global static (!) buffer that holds the ASCII
 *         representation of addr
 */
char *ipaddr_ntoa(const ip_addr_t *addr)
{
	if (addr == NULL) {
		return NULL;
	}
	if (IP_IS_V6(addr)) {
		return ip6addr_ntoa(ip_2_ip6(addr));
	} else {
		return ip4addr_ntoa(ip_2_ip4(addr));
	}
}

/**
 * @ingroup ipaddr
 * Same as ipaddr_ntoa, but reentrant since a user-supplied buffer is used.
 *
 * @param addr ip address in network order to convert
 * @param buf target buffer where the string is stored
 * @param buflen length of buf
 * @return either pointer to buf which now holds the ASCII
 *         representation of addr or NULL if buf was too small
 */
char *ipaddr_ntoa_r(const ip_addr_t *addr, char *buf, int buflen)
{
	if (addr == NULL) {
		return NULL;
	}
	if (IP_IS_V6(addr)) {
		return ip6addr_ntoa_r(ip_2_ip6(addr), buf, buflen);
	} else {
		return ip4addr_ntoa_r(ip_2_ip4(addr), buf, buflen);
	}
}

/**
 * @ingroup ipaddr
 * Convert IP address string (both versions) to numeric.
 * The version is auto-detected from the string.
 *
 * @param cp IP address string to convert
 * @param addr conversion result is stored here
 * @return 1 on success, 0 on error
 */
int ipaddr_aton(const char *cp, ip_addr_t *addr)
{
	if (cp == NULL)
		return 0;
	if (strchr(cp, ':') != NULL) {
		if (addr)
			IP_SET_TYPE_VAL(*addr, IPADDR_TYPE_V6);
		return ip6addr_aton(cp, ip_2_ip6(addr));
	}
	if (addr)
		IP_SET_TYPE_VAL(*addr, IPADDR_TYPE_V4);
	return ip4addr_aton(cp, ip_2_ip4(addr));
}

/**
 * If both IP versions are enabled, this function can dispatch packets to the correct one.
 */
err_t ip_input(struct rte_mbuf *p, struct netif *inp)
{
	DPIP_DEBUGF(IP_DEBUG,
		    ("IP_HDR_GET_VERSION %d\n",
		     IP_HDR_GET_VERSION(rte_pktmbuf_mtod(p, u8_t *))));
	if (IP_HDR_GET_VERSION(rte_pktmbuf_mtod(p, u8_t *)) == 6) {
		return ip6_input(p, inp);
	}
	return ip4_input(p, inp);
}
