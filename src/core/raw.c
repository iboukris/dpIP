/**
 * @file
 * Implementation of raw protocol PCBs for low-level handling of
 * different types of protocols besides (or overriding) those
 * already available in dpIP.<br>
 * See also @ref raw_raw
 *
 * @defgroup raw_raw RAW
 * @ingroup callbackstyle_api
 * Implementation of raw protocol PCBs for low-level handling of
 * different types of protocols besides (or overriding) those
 * already available in dpIP.<br>
 * @see @ref api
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

#include "dpip/memp.h"
#include "dpip/ip_addr.h"
#include "dpip/netif.h"
#include "dpip/raw.h"
#include "dpip/ip.h"
#include "dpip/ip6.h"
#include "dpip/stats.h"
#include "dpip/inet_chksum.h"
#include "dpip/prot/ethernet.h"

#include <sys/queue.h>
#include <string.h>
#include <stdlib.h>

/** The list of RAW PCBs */
TAILQ_HEAD(raw_pcb_list, raw_pcb);
static __thread struct raw_pcb_list raw_pcbs;
/* where raw_input()'s walk goes next: a receive callback may remove any
   pcb, and raw_remove() moves this past the one it frees */
static __thread struct raw_pcb *raw_input_next;

static u8_t
raw_input_local_match(struct raw_pcb *pcb, u8_t broadcast,
                      const ip_addr_t *dest_addr, struct netif *inp)
{
  /* check if PCB is bound to specific netif */
  if ((pcb->netif_idx != NETIF_NO_INDEX) &&
      (pcb->netif_idx != netif_get_index(inp))) {
    return 0;
  }

  /* Dual-stack: PCBs listening to any IP type also listen to any IP address */
  if (IP_IS_ANY_TYPE_VAL(pcb->local_ip)) {
    return 1;
  }

  /* Only need to check PCB if incoming IP version matches PCB IP version */
  if (!IP_ADDR_PCB_VERSION_MATCH_EXACT(pcb, dest_addr)) {
    return 0;
  }
  /* catch all; an IPv4 broadcast reaches only these */
  if (ip_addr_isany(&pcb->local_ip)) {
    return 1;
  }
  return !broadcast && ip_addr_eq(&pcb->local_ip, dest_addr);
}

/* Offer an incoming packet (data at its IP header) to the RAW pcbs of its
   protocol: RAW_INPUT_EATEN when a receive callback took it (the caller
   must not touch it again), RAW_INPUT_DELIVERED when one saw it but left
   it, RAW_INPUT_NONE when none matched. */
u8_t
raw_input(struct rte_mbuf *p, struct netif *inp, u8_t proto)
{
  const struct ip_data *ipd = ip_current_input();
  const ip_addr_t *src = ip_current_src_addr(ipd), *dest = ip_current_dest_addr(ipd);
  struct raw_pcb *pcb;
  u8_t broadcast;
  u8_t ret = RAW_INPUT_NONE;

  if (TAILQ_EMPTY(&raw_pcbs)) {
    return RAW_INPUT_NONE;
  }
  broadcast = IP_IS_V4(dest) && ip4_addr_isbroadcast(ip_2_ip4(dest), inp);

  for (pcb = TAILQ_FIRST(&raw_pcbs); pcb != NULL; pcb = raw_input_next) {
    raw_input_next = TAILQ_NEXT(pcb, next);
    if ((pcb->protocol == proto) && raw_input_local_match(pcb, broadcast, dest, inp) &&
        (((pcb->flags & RAW_FLAGS_CONNECTED) == 0) ||
         ip_addr_eq(&pcb->remote_ip, src)) &&
        (pcb->recv != NULL)) {
      ret = RAW_INPUT_DELIVERED;
      if (pcb->recv(pcb->recv_arg, pcb, p, src) != 0) {
        ret = RAW_INPUT_EATEN;
        break;
      }
    }
  }
  raw_input_next = NULL;
  return ret;
}

/**
 * @ingroup raw_raw
 * Bind a RAW PCB.
 *
 * @param pcb RAW PCB to be bound with a local address ipaddr.
 * @param ipaddr local IP address to bind with. Use IP4_ADDR_ANY to
 * bind to all local interfaces.
 *
 * @return lwIP error code.
 * - ERR_OK. Successful. No error occurred.
 * - ERR_USE. The specified IP address is already bound to by
 * another RAW PCB.
 *
 * @see raw_disconnect()
 */
err_t
raw_bind(struct raw_pcb *pcb, const ip_addr_t *ipaddr)
{
  if ((pcb == NULL) || (ipaddr == NULL)) {
    return ERR_VAL;
  }
  ip_addr_set_ipaddr(&pcb->local_ip, ipaddr);
  /* input addresses are zoned: so must be what they are compared with */
  if (IP_IS_V6(&pcb->local_ip) &&
      ip6_addr_lacks_zone(ip_2_ip6(&pcb->local_ip), IP6_UNICAST)) {
    ip6_addr_select_zone(ip_2_ip6(&pcb->local_ip), ip_2_ip6(&pcb->local_ip));
  }
  return ERR_OK;
}

/**
 * @ingroup raw_raw
 * Bind an RAW PCB to a specific netif.
 * After calling this function, all packets received via this PCB
 * are guaranteed to have come in via the specified netif, and all
 * outgoing packets will go out via the specified netif.
 *
 * @param pcb RAW PCB to be bound with netif.
 * @param netif netif to bind to. Can be NULL.
 */
void
raw_bind_netif(struct raw_pcb *pcb, const struct netif *netif)
{
  if (netif != NULL) {
    pcb->netif_idx = netif_get_index(netif);
  } else {
    pcb->netif_idx = NETIF_NO_INDEX;
  }
}

/**
 * @ingroup raw_raw
 * Connect an RAW PCB. This function is required by upper layers
 * of lwip. Using the raw api you could use raw_sendto() instead
 *
 * This will associate the RAW PCB with the remote address.
 *
 * @param pcb RAW PCB to be connected with remote address ipaddr and port.
 * @param ipaddr remote IP address to connect with.
 *
 * @return lwIP error code
 *
 * @see raw_disconnect() and raw_sendto()
 */
err_t
raw_connect(struct raw_pcb *pcb, const ip_addr_t *ipaddr)
{
  if ((pcb == NULL) || (ipaddr == NULL)) {
    return ERR_VAL;
  }
  ip_addr_set_ipaddr(&pcb->remote_ip, ipaddr);
  if (IP_IS_V6(&pcb->remote_ip) &&
      ip6_addr_lacks_zone(ip_2_ip6(&pcb->remote_ip), IP6_UNICAST)) {
    ip6_addr_select_zone(ip_2_ip6(&pcb->remote_ip), ip_2_ip6(&pcb->local_ip));
  }
  raw_set_flags(pcb, RAW_FLAGS_CONNECTED);
  return ERR_OK;
}

/**
 * @ingroup raw_raw
 * Disconnect a RAW PCB.
 *
 * @param pcb the raw pcb to disconnect.
 */
void
raw_disconnect(struct raw_pcb *pcb)
{
  /* reset remote address association */
  if (IP_IS_ANY_TYPE_VAL(pcb->local_ip)) {
    ip_addr_copy(pcb->remote_ip, *IP_ANY_TYPE);
  } else {
    ip_addr_set_any(IP_IS_V6_VAL(pcb->remote_ip), &pcb->remote_ip);
  }
  /* mark PCB as unconnected */
  raw_clear_flags(pcb, RAW_FLAGS_CONNECTED);
}

/**
 * @ingroup raw_raw
 * Set the callback function for received packets that match the
 * raw PCB's protocol and binding.
 *
 * The callback function MUST either
 * - eat the packet by calling rte_pktmbuf_free() and returning non-zero. The
 *   packet will not be passed to other raw PCBs or other protocol layers.
 * - not free the packet, and return zero. The packet will be matched
 *   against further PCBs and/or forwarded to another protocol layers.
 */
void
raw_recv(struct raw_pcb *pcb, raw_recv_fn recv, void *recv_arg)
{
  /* remember recv() callback and user data */
  pcb->recv = recv;
  pcb->recv_arg = recv_arg;
}

/**
 * @ingroup raw_raw
 * Send the raw IP packet to the given address. An IP header will be prepended
 * to the packet, unless the RAW_FLAGS_HDRINCL flag is set on the PCB. In that
 * case, the packet must include an IP header, which will then be sent as is.
 *
 * @param pcb the raw pcb which to send
 * @param p the IP payload to send
 * @param ipaddr the destination address of the IP packet
 *
 */
err_t
raw_sendto(struct raw_pcb *pcb, struct rte_mbuf *p, const ip_addr_t *ipaddr)
{
  struct netif *netif;
  const ip_addr_t *src_ip;

  if ((pcb == NULL) || (ipaddr == NULL) || !IP_ADDR_PCB_VERSION_MATCH(pcb, ipaddr)) {
    return ERR_VAL;
  }

  if (pcb->netif_idx != NETIF_NO_INDEX) {
    netif = netif_get_by_index(pcb->netif_idx);
  } else {
    netif = ip_route(&pcb->local_ip, ipaddr);
  }

  if (netif == NULL) {
    return ERR_RTE;
  }

  if (ip_addr_isany(&pcb->local_ip) || ip_addr_ismulticast(&pcb->local_ip)) {
    /* use outgoing network interface IP address as source address */
    src_ip = ip_netif_get_local_ip(netif, ipaddr);
    if (src_ip == NULL) {
      return ERR_RTE;
    }
  } else {
    /* use RAW PCB local IP address as source address */
    src_ip = &pcb->local_ip;
  }

  return raw_sendto_if_src(pcb, p, ipaddr, netif, src_ip);
}

/**
 * @ingroup raw_raw
 * Send the raw IP packet to the given address, using a particular outgoing
 * netif and source IP address. An IP header will be prepended to the packet,
 * unless the RAW_FLAGS_HDRINCL flag is set on the PCB. In that case, the
 * packet must include an IP header, which will then be sent as is.
 *
 * @param pcb RAW PCB used to send the data
 * @param p chain of pbufs to be sent
 * @param dst_ip destination IP address
 * @param netif the netif used for sending
 * @param src_ip source IP address
 */
err_t
raw_sendto_if_src(struct raw_pcb *pcb, struct rte_mbuf *p, const ip_addr_t *dst_ip,
                  struct netif *netif, const ip_addr_t *src_ip)
{
  err_t err;
  struct rte_mbuf *q; /* q will be sent down the stack */
  u16_t header_size;
  u8_t ttl;

  if ((pcb == NULL) || (dst_ip == NULL) || (netif == NULL) || (src_ip == NULL) ||
      !IP_ADDR_PCB_VERSION_MATCH(pcb, src_ip) || !IP_ADDR_PCB_VERSION_MATCH(pcb, dst_ip)) {
    return ERR_VAL;
  }

  header_size = (
                  IP_IS_V6(dst_ip) ? IP6_HLEN : IP_HLEN);

  /* Handle the HDRINCL option as an exception: none of the code below applies
   * to this case, and sending the packet needs to be done differently too. */
  if (pcb->flags & RAW_FLAGS_HDRINCL) {
    /* A full header *must* be present in the first pbuf of the chain, as the
     * output routines may access its fields directly. */
    if (rte_pktmbuf_data_len(p) < header_size) {
      return ERR_VAL;
    }
    p->ol_flags &= ~RTE_MBUF_F_TX_L4_MASK;	/* the application's checksums */
    NETIF_SET_HINTS(netif, &pcb->netif_hints);
    err = ip_output_if_hdrincl(p, src_ip, dst_ip, netif);
    NETIF_RESET_HINTS(netif);
    return err;
  }

  /* still the driver's from an earlier send (a buffered frame), or a
     clone sharing another's buffer: refused before anything is written
     into it, which would corrupt that frame */
  if (rte_mbuf_refcnt_read(p) != 1 || RTE_MBUF_CLONED(p)) {
    return ERR_VAL;
  }
  /* no device checksum on the application's data, whatever flags its
     mbuf came with: the IP layer would write at an L4 header's offset */
  p->ol_flags &= ~RTE_MBUF_F_TX_L4_MASK;
  /* room in the 16-bit IP length (IPv6's leaves out its own header)? */
  if (rte_pktmbuf_pkt_len(p) + (IP_IS_V6(dst_ip) ? 0 : IP_HLEN) > 0xFFFF) {
    return ERR_MEM;
  }
  /* not enough room in p for every header down to a VLAN tag over IPv6? */
  if (rte_pktmbuf_headroom(p) < SIZEOF_ETH_HDR + SIZEOF_VLAN_HDR + IP6_HLEN) {
    q = pbuf_header_chain(p, 0);	/* the IP layer adds the header */
    if (q == NULL) {
      return ERR_MEM;
    }
  } else {
    /* first pbuf q equals given pbuf */
    q = p;
  }


  /* If requested, based on the IPV6_CHECKSUM socket option per RFC3542,
     compute the checksum and update the checksum in the payload. */
  if (IP_IS_V6(dst_ip) && pcb->chksum_reqd &&
      rte_pktmbuf_data_len(p) >= pcb->chksum_offset + 2u) {
    u8_t *field = rte_pktmbuf_mtod(p, u8_t *) + pcb->chksum_offset;
    u16_t chksum;

    memset(field, 0, sizeof(chksum));	/* not part of the sum */
    /* q: chained behind it, p's own pkt_len is its first segment's */
    chksum = ip6_chksum_pseudo(q, pcb->protocol, rte_pktmbuf_pkt_len(q),
                               ip_2_ip6(src_ip), ip_2_ip6(dst_ip));
    memcpy(field, &chksum, sizeof(chksum));
  }

  /* Determine TTL to use */
  ttl = pcb->ttl;

  NETIF_SET_HINTS(netif, &pcb->netif_hints);
  err = ip_output_if(q, src_ip, dst_ip, ttl, pcb->tos, pcb->protocol, netif);
  NETIF_RESET_HINTS(netif);

  if (q != p) {
    pbuf_header_unchain(q, p);
  }
  return err;
}

/**
 * @ingroup raw_raw
 * Send the raw IP packet to the address given by raw_connect()
 *
 * @param pcb the raw pcb which to send
 * @param p the IP payload to send
 *
 */
err_t
raw_send(struct raw_pcb *pcb, struct rte_mbuf *p)
{
  return raw_sendto(pcb, p, &pcb->remote_ip);
}

/**
 * @ingroup raw_raw
 * Remove an RAW PCB.
 *
 * @param pcb RAW PCB to be removed. The PCB is removed from the list of
 * RAW PCB's and the data structure is freed from memory.
 *
 * @see raw_new()
 */
void
raw_remove(struct raw_pcb *pcb)
{
  if (raw_input_next == pcb) {
    raw_input_next = TAILQ_NEXT(pcb, next);
  }
  TAILQ_REMOVE(&raw_pcbs, pcb, next);
  memp_free(MEMP_RAW_PCB, pcb);
}

void raw_set_ipv6_checksum(struct raw_pcb *pcb, int offset)
{
  pcb->chksum_reqd = offset >= 0;
  pcb->chksum_offset = offset >= 0 ? (u16_t)offset : 0;
}

void raw_init(void)
{
  TAILQ_INIT(&raw_pcbs);
}

void raw_fini(void)
{
  struct raw_pcb *pcb;

  while ((pcb = TAILQ_FIRST(&raw_pcbs)) != NULL) {
    raw_remove(pcb);
  }
}

/**
 * @ingroup raw_raw
 * Create a RAW PCB.
 *
 * @return The RAW PCB which was created. NULL if the PCB data structure
 * could not be allocated.
 *
 * @param proto the protocol number of the IPs payload (e.g. IP_PROTO_ICMP)
 *
 * @see raw_remove()
 */
struct raw_pcb *
raw_new(u8_t proto)
{
  struct raw_pcb *pcb;

  pcb = (struct raw_pcb *)memp_malloc(MEMP_RAW_PCB);
  if (pcb != NULL) {
    memset(pcb, 0, sizeof(struct raw_pcb));
    pcb->protocol = proto;
    pcb->ttl = IP_DEFAULT_TTL;
    TAILQ_INSERT_HEAD(&raw_pcbs, pcb, next);
  }
  return pcb;
}

/**
 * @ingroup raw_raw
 * Create a RAW PCB for specific IP type.
 *
 * @return The RAW PCB which was created. NULL if the PCB data structure
 * could not be allocated.
 *
 * @param type IP address type, see @ref lwip_ip_addr_type definitions.
 * If you want to listen to IPv4 and IPv6 (dual-stack) packets,
 * supply @ref IPADDR_TYPE_ANY as argument and bind to @ref IP_ANY_TYPE.
 * @param proto the protocol number (next header) of the IPv6 packet payload
 *              (e.g. IP6_NEXTH_ICMP6)
 *
 * @see raw_remove()
 */
struct raw_pcb *
raw_new_ip_type(u8_t type, u8_t proto)
{
  struct raw_pcb *pcb;
  pcb = raw_new(proto);
  if (pcb != NULL) {
    IP_SET_TYPE_VAL(pcb->local_ip,  type);
    IP_SET_TYPE_VAL(pcb->remote_ip, type);
  }
  return pcb;
}

void raw_netif_ip_addr_changed(const ip_addr_t *old_addr, const ip_addr_t *new_addr)
{
  struct raw_pcb *rpcb;

  if (!ip_addr_isany(old_addr) && !ip_addr_isany(new_addr)) {
    TAILQ_FOREACH(rpcb, &raw_pcbs, next) {
      if (ip_addr_eq(&rpcb->local_ip, old_addr)) {
        ip_addr_copy(rpcb->local_ip, *new_addr);
      }
    }
  }
}
