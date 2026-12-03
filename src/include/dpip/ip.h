/**
 * @file
 * IP API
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
#ifndef DPIP_HDR_IP_H
#define DPIP_HDR_IP_H

#include "dpip/opt.h"

#include "dpip/pbuf.h"
#include "dpip/ip_addr.h"
#include "dpip/err.h"
#include "dpip/netif.h"
#include "dpip/ip4.h"
#include "dpip/ip6.h"
#include "dpip/prot/ip.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Passed as the destination to ip_output_if(): the IP
   header is already in the mbuf (RAW with IP_HDRINCL, ICMP replies built
   in place). */
#define DPIP_IP_HDRINCL  NULL

/* Headers are prepended into p in place: refused while somebody else (a
   driver still transmitting an earlier send of it) holds p, or while p is
   a clone sharing another mbuf's buffer. */
#define DPIP_IP_CHECK_PBUF_REF_COUNT_FOR_TX(p) do { \
	if (rte_mbuf_refcnt_read(p) != 1 || RTE_MBUF_CLONED(p)) \
		return ERR_VAL; \
} while (0)

/** This is the common part of all PCB types. It needs to be at the
   beginning of a PCB type definition. It is located here so that
   changes to this common part are made in one location instead of
   having to change all PCB structs. */
#define IP_PCB                             \
  /* ip addresses in network byte order */ \
  ip_addr_t local_ip;                      \
  ip_addr_t remote_ip;                     \
  /* Bound netif index */                  \
  u8_t netif_idx;                          \
  /* Socket options */                     \
  u8_t so_options;                         \
  /* Type Of Service */                    \
  u8_t tos;                                \
  /* Time To Live */                       \
  u8_t ttl;                                \
  /* link layer address resolution hint */ \
  struct netif_hint netif_hints

/* pcb options (ip_set_option()); the values of BSD's SO_* */
#define SOF_REUSEADDR     0x04U	/* allow local address reuse */
#define SOF_KEEPALIVE     0x08U	/* keep connections alive */

/* These flags are inherited (e.g. from a listen-pcb to a connection-pcb): */
#define SOF_INHERITED   (SOF_REUSEADDR|SOF_KEEPALIVE)

/** Input state of the packet being processed (on ip4_input/ip6_input's stack). */
struct ip_data {
  /** The interface that accepted the packet for the current callback invocation. */
	struct netif *current_netif;
  /** Header of the input packet currently being processed. */
	const struct ip_hdr *current_ip4_header;
  /** Header of the input IPv6 packet currently being processed. */
	struct dpip_ip6_hdr *current_ip6_header;
  /** Total header length of current_ip4/6_header (i.e. after this, the UDP/TCP header starts) */
	u16_t current_ip_header_tot_len;
  /** The IPv6 packet came with a Fragment header: alone behind it, or reassembled */
	u8_t current_ip6_fragmented;
  /** Source IP address of current_header */
	ip_addr_t current_iphdr_src;
  /** Destination IP address of current_header */
	ip_addr_t current_iphdr_dest;
};

/* Accessors of the packet being delivered: ipd is ip_current_input(),
   non-NULL only inside a receive callback. */
/** The interface that accepted the current packet (weak host model: not
 * necessarily the one it arrived on). */
#define ip_current_netif(ipd)      ((ipd)->current_netif)
/** Total header length of ip(6)_current_header() (i.e. after this, the UDP/TCP header starts) */
#define ip_current_header_tot_len(ipd) ((ipd)->current_ip_header_tot_len)
/** Source IP address of current_header */
#define ip_current_src_addr(ipd)   (&(ipd)->current_iphdr_src)
/** Destination IP address of current_header */
#define ip_current_dest_addr(ipd)  (&(ipd)->current_iphdr_dest)

/** IPv4 header of the current packet (NULL for IPv6) */
#define ip4_current_header(ipd)    (ipd)->current_ip4_header
/** IPv6 header of the current packet (NULL for IPv4) */
#define ip6_current_header(ipd)      ((const struct dpip_ip6_hdr*)((ipd)->current_ip6_header))
/** Returns TRUE if the current IP input packet is IPv6, FALSE if it is IPv4 */
#define ip_current_is_v6(ipd)        (ip6_current_header(ipd) != NULL)
/** Source IPv6 address of current_header */
#define ip6_current_src_addr(ipd)    (ip_2_ip6(&(ipd)->current_iphdr_src))
/** Destination IPv6 address of current_header */
#define ip6_current_dest_addr(ipd)   (ip_2_ip6(&(ipd)->current_iphdr_dest))

/** Source IP4 address of current_header */
#define ip4_current_src_addr(ipd)     (ip_2_ip4(&(ipd)->current_iphdr_src))
/** Destination IP4 address of current_header */
#define ip4_current_dest_addr(ipd)    (ip_2_ip4(&(ipd)->current_iphdr_dest))

/** Gets an IP pcb option (SOF_* flags) */
#define ip_get_option(pcb, opt)   ((pcb)->so_options & (opt))
/** Sets an IP pcb option (SOF_* flags) */
#define ip_set_option(pcb, opt)   ((pcb)->so_options = (u8_t)((pcb)->so_options | (opt)))
/** Resets an IP pcb option (SOF_* flags) */
#define ip_reset_option(pcb, opt) ((pcb)->so_options = (u8_t)((pcb)->so_options & ~(opt)))

/**
 * @ingroup ip
 * Output IP packet to specified interface
 */
#define ip_output_if(p, src, dest, ttl, tos, proto, netif) \
        (IP_IS_V6(dest) ? \
        ip6_output_if(p, ip_2_ip6(src), ip_2_ip6(dest), ttl, tos, proto, netif) : \
        ip4_output_if(p, ip_2_ip4(src), ip_2_ip4(dest), ttl, tos, proto, netif))
/**
 * @ingroup ip
 * Output IP packet to interface specifying source address
 */
#define ip_output_if_src(p, src, dest, ttl, tos, proto, netif) \
        (IP_IS_V6(dest) ? \
        ip6_output_if_src(p, ip_2_ip6(src), ip_2_ip6(dest), ttl, tos, proto, netif) : \
        ip4_output_if_src(p, ip_2_ip4(src), ip_2_ip4(dest), ttl, tos, proto, netif))
/** Output IP packet that already includes an IP header. */
#define ip_output_if_hdrincl(p, src, dest, netif) \
        (IP_IS_V6(dest) ? \
        ip6_output_if(p, ip_2_ip6(src), DPIP_IP_HDRINCL, 0, 0, 0, netif) : \
        ip4_output_if(p, ip_2_ip4(src), DPIP_IP_HDRINCL, 0, 0, 0, netif))
/**
 * @ingroup ip
 * Get netif for address combination. See \ref ip6_route and \ref ip4_route
 */
#define ip_route(src, dest) \
        (IP_IS_V6(dest) ? \
        ip6_route(ip_2_ip6(src), ip_2_ip6(dest)) : \
        ip4_route(ip_2_ip4(dest)))
/**
 * @ingroup ip
 * Get netif for IP.
 */
#define ip_netif_get_local_ip(netif, dest) (IP_IS_V6(dest) ? \
        ip6_netif_get_local_ip(netif, ip_2_ip6(dest)) : \
        ip4_netif_get_local_ip(netif))

err_t ip_input(struct rte_mbuf *p, struct netif *inp);

/* The settings below back to their defaults; called by dpip_init(). */
void ip_init(void);

/* Forward packets that are not for us (IPv4 and IPv6), including back out
   the interface they arrived on.  Off by default. */
void ip_set_forwarding(int on);
int ip_forwarding(void);

/* The packet being delivered: valid inside a receive callback (udp_recv,
   raw_recv, tcp_recv, tcp_accept), NULL elsewhere.  Gives a wildcard-bound
   pcb the address a datagram was sent to (RFC 1122 4.1.3.5):
   ip_current_dest_addr(ip_current_input()). */
const struct ip_data *ip_current_input(void);
void ip_set_current_input(const struct ip_data *ipd);	/* internal */

/* May another ICMP/ICMPv6 error message be originated now?  Token bucket
   of ICMP_ERROR_RATE per second; ip_icmp_error_rate_set() changes the
   rate (0: no limit) and refills the bucket. */
int ip_icmp_error_allowed(void);
void ip_icmp_error_rate_set(unsigned per_second);

/* An ICMP/ICMPv6 error arrived about a datagram we sent (its addresses,
   ports and TCP sequence number quoted); hand it to the transport (RFC 1122
   4.1.3.3, 4.2.3.9).  hard: a destination unreachable that is not transient. */
void ip_icmp_unreach(const ip_addr_t *local, u16_t local_port,
		     const ip_addr_t *remote, u16_t remote_port, u8_t proto,
		     u32_t seq, int hard);

/* Checksum offload on output.  A transport whose netif leaves its checksum
   to the device (NETIF_CHECKSUM_GEN_TCP/UDP clear) marks the mbuf instead
   of summing: ip_tx_cksum_l4() sets RTE_MBUF_F_TX_TCP/UDP_CKSUM and l4_len,
   or clears them when it sums itself.  The IP layer, header in place (p's
   data at it, hlen bytes), then calls ip_tx_cksum_prepare(): the IPv4
   header checksum is left to the device the same way (GEN_IP clear), a
   marked transport gets the pseudo-header sum the device starts from --
   or, when the packet is about to be fragmented, which no device sums
   across, its whole checksum in software. */
void ip_tx_cksum_l4(struct netif *netif, struct rte_mbuf *p, u8_t proto, u16_t l4_len);
void ip_tx_cksum_prepare(struct netif *netif, struct rte_mbuf *p, u16_t hlen,
			 int v6, int fragmenting);
/* Forwarding: a TCP/UDP checksum the receiving device vouched for without
   it being in the packet (RTE_MBUF_F_RX_L4_CKSUM_NONE: virtio's NEEDS_CSUM
   from a guest that offloads it, the field holding the pseudo-header sum)
   is marked like a transport's own, for ip_tx_cksum_prepare() to have it
   completed.  p's data is at the IP header, the transport's hlen in; not
   for a fragment. */
void ip_forward_cksum_l4(struct rte_mbuf *p, u16_t hlen, int v6, u8_t proto);

#ifdef __cplusplus
}
#endif
#endif				/* DPIP_HDR_IP_H */
