/**
 * @file
 * User Datagram Protocol module<br>
 * See also @ref udp_raw
 *
 * @defgroup udp_raw UDP
 * @ingroup callbackstyle_api
 * User Datagram Protocol module<br>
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
#include "dpip/sys.h"
#include "dpip/init.h"


#include "dpip/udp.h"
#include "dpip/memp.h"
#include "dpip/inet_chksum.h"
#include "dpip/ip_addr.h"
#include "dpip/ip6.h"
#include "dpip/ip6_addr.h"
#include "dpip/netif.h"
#include "dpip/icmp.h"
#include "dpip/icmp6.h"
#include "dpip/stats.h"
#include "dpip/prot/ethernet.h"
#include "dpip/prot/ip4.h"
#include "dpip/prot/ip6.h"

#include <string.h>

/* From http://www.iana.org/assignments/port-numbers:
   "The Dynamic and/or Private Ports are those from 49152 through 65535" */
#define UDP_LOCAL_PORT_RANGE_START  0xc000
#define UDP_LOCAL_PORT_RANGE_END    0xffff
#define UDP_ENSURE_LOCAL_PORT_RANGE(port) ((u16_t)(((port) & (u16_t)~UDP_LOCAL_PORT_RANGE_START) + UDP_LOCAL_PORT_RANGE_START))

/* The list of UDP PCBs */
__thread struct udp_pcb_list udp_pcbs;

/**
 * Initialize this module.
 */
void
udp_init(void)
{
  TAILQ_INIT(&udp_pcbs);
}

void
udp_fini(void)
{
  struct udp_pcb *pcb;

  while ((pcb = TAILQ_FIRST(&udp_pcbs)) != NULL) {
    udp_remove(pcb);
  }
}

/**
 * Allocate a new local UDP port.
 *
 * @return a new (free) local UDP port number
 */
static u16_t
udp_new_port(void)
{
  /* a random start per call, not per stack: RFC 6056 Algorithm 1 */
  u16_t n = 0, port = UDP_ENSURE_LOCAL_PORT_RANGE(DPIP_RAND());
  struct udp_pcb *pcb;

again:
  if (port++ == UDP_LOCAL_PORT_RANGE_END) {
    port = UDP_LOCAL_PORT_RANGE_START;
  }
  TAILQ_FOREACH(pcb, &udp_pcbs, next) {
    if (pcb->local_port == port) {
      if (++n > (UDP_LOCAL_PORT_RANGE_END - UDP_LOCAL_PORT_RANGE_START)) {
        return 0;
      }
      goto again;
    }
  }
  return port;
}

/** Does the datagram's destination match the pcb's local address?
 *
 * @param broadcast 1 if this is an IPv4 broadcast (global or subnet-only)
 */
static u8_t
udp_input_local_match(struct udp_pcb *pcb, struct netif *inp, u8_t broadcast,
		      const ip_addr_t *dest)
{
  if ((pcb->netif_idx != NETIF_NO_INDEX) &&
      (pcb->netif_idx != netif_get_index(inp))) {
    return 0;
  }
  if (IP_IS_ANY_TYPE_VAL(pcb->local_ip)) {
    return 1;
  }
  if (IP_GET_TYPE(&pcb->local_ip) != IP_GET_TYPE(dest)) {
    return 0;
  }
  if (ip_addr_isany(&pcb->local_ip)) {
    return 1;
  }
  if (broadcast) {
    /* a subnet broadcast is for every pcb bound in that subnet */
    return (netif_ip4_addr(inp)->addr & netif_ip4_netmask(inp)->addr) ==
           (ip_2_ip4(&pcb->local_ip)->addr & netif_ip4_netmask(inp)->addr);
  }
  return ip_addr_eq(&pcb->local_ip, dest);
}

/* An ICMP error (unreachable, time exceeded, parameter problem) about a
   datagram we sent: a pcb connected to that peer gets its receive callback
   with no datagram (RFC 1122 4.1.3.3). */
void udp_icmp_unreach(const ip_addr_t *local, u16_t local_port,
                      const ip_addr_t *remote, u16_t remote_port)
{
  struct udp_pcb *pcb;

  TAILQ_FOREACH(pcb, &udp_pcbs, next) {
    if ((pcb->flags & UDP_FLAGS_CONNECTED) &&
        pcb->local_port == local_port && pcb->remote_port == remote_port &&
        ip_addr_eq(&pcb->remote_ip, remote) &&
        (ip_addr_isany(&pcb->local_ip) || ip_addr_eq(&pcb->local_ip, local))) {
      if (pcb->recv != NULL) {
        pcb->recv(pcb->recv_arg, pcb, NULL, remote, remote_port);
      }
      return;	/* the callback may have removed it */
    }
  }
}

/**
 * Process an incoming UDP datagram.
 *
 * Given an incoming UDP datagram (as a chain of pbufs) this function
 * finds a corresponding UDP PCB and hands over the pbuf to the pcbs
 * recv function. If no pcb is found or the datagram is incorrect, the
 * pbuf is freed.
 *
 * @param p pbuf to be demultiplexed to a UDP PCB (p->payload pointing to the UDP header)
 * @param inp network interface on which the datagram was received.
 * @param ipd the IP layer's view of the packet (addresses, header length)
 */
void
udp_input(struct rte_mbuf *p, struct netif *inp, struct ip_data *ipd)
{
  struct udp_hdr *udphdr;
  struct udp_pcb *pcb, *uncon_pcb;
  u16_t src, dest;
  u8_t broadcast;
  u8_t for_us = 0;
  u8_t version;
  ip_addr_t src_ip, dest_ip;

  DPIP_ASSERT("udp_input: invalid pbuf", p != NULL);
  DPIP_ASSERT("udp_input: invalid netif", inp != NULL);

  UDP_STATS_INC(udp.recv);

  /* Check minimum length (UDP header) */
  if (p->data_len < UDP_HLEN) {
    DPIP_DEBUGF(UDP_DEBUG,
                ("udp_input: short UDP datagram (%"U16_F" bytes) discarded\n", rte_pktmbuf_pkt_len(p)));
    UDP_STATS_INC(udp.lenerr);
    UDP_STATS_INC(udp.drop);
    rte_pktmbuf_free(p);
    return;
  }

  udphdr = (struct udp_hdr *)rte_pktmbuf_mtod(p, void *);

  /* the datagram ends where its length field says, within what IP
     delivered; anything beyond is not part of it */
  {
    u16_t ulen = rte_be_to_cpu_16(udphdr->len);

    if (ulen < UDP_HLEN || ulen > rte_pktmbuf_pkt_len(p)) {
      DPIP_DEBUGF(UDP_DEBUG, ("udp_input: bad UDP length %"U16_F" (packet %"U16_F")\n",
                              ulen, rte_pktmbuf_pkt_len(p)));
      UDP_STATS_INC(udp.lenerr);
      UDP_STATS_INC(udp.drop);
      rte_pktmbuf_free(p);
      return;
    }
    if (ulen < rte_pktmbuf_pkt_len(p)) {
      pbuf_realloc(p, ulen);
    }
  }

  ip_addr_copy(src_ip, *ip_current_src_addr(ipd));
  ip_addr_copy(dest_ip, *ip_current_dest_addr(ipd));
  version = IP_IS_V6(&dest_ip) ? 6 : 4;

  DPIP_DEBUGF(UDP_DEBUG, ("udp_input: received datagram of length %"U16_F"\n", rte_pktmbuf_pkt_len(p)));

  /* convert src and dest ports to host byte order */
  src = rte_be_to_cpu_16(udphdr->src);
  dest = rte_be_to_cpu_16(udphdr->dest);

  /* print the UDP source and destination */
  DPIP_DEBUGF(UDP_DEBUG, ("udp ("));
  ip_addr_debug_print_val(UDP_DEBUG, dest_ip);
  DPIP_DEBUGF(UDP_DEBUG, (", %"U16_F") <-- (", dest));
  ip_addr_debug_print_val(UDP_DEBUG, src_ip);
  DPIP_DEBUGF(UDP_DEBUG, (", %"U16_F")\n", src));

  broadcast = version == 4 && ip4_addr_isbroadcast(ip_2_ip4(&dest_ip), inp);

  pcb = NULL;
  uncon_pcb = NULL;
  /* Iterate through the UDP pcb list for a matching pcb.
   * 'Perfect match' pcbs (connected to the remote port & ip address) are
   * preferred. If no perfect match is found, the first unconnected pcb that
   * matches the local port and ip address gets the datagram. */
  TAILQ_FOREACH(pcb, &udp_pcbs, next) {
    /* print the PCB local and remote address */
    DPIP_DEBUGF(UDP_DEBUG, ("pcb ("));
    ip_addr_debug_print_val(UDP_DEBUG, pcb->local_ip);
    DPIP_DEBUGF(UDP_DEBUG, (", %"U16_F") <-- (", pcb->local_port));
    ip_addr_debug_print_val(UDP_DEBUG, pcb->remote_ip);
    DPIP_DEBUGF(UDP_DEBUG, (", %"U16_F")\n", pcb->remote_port));

    /* compare PCB local addr+port to UDP destination addr+port */
    if ((pcb->local_port == dest) &&
        (udp_input_local_match(pcb, inp, broadcast, &dest_ip) != 0)) {
      if ((pcb->flags & UDP_FLAGS_CONNECTED) == 0) {
        if (uncon_pcb == NULL) {
          /* the first unconnected matching PCB */
          uncon_pcb = pcb;
        }
      }

      /* compare PCB remote addr+port to UDP source addr+port */
      if ((pcb->remote_port == src) &&
          (ip_addr_isany_val(pcb->remote_ip) ||
           ip_addr_eq(&pcb->remote_ip, &src_ip))) {
        /* the first fully matching PCB: to the front, for the next one */
        TAILQ_REMOVE(&udp_pcbs, pcb, next);
        TAILQ_INSERT_HEAD(&udp_pcbs, pcb, next);
        break;
      }
    }
  }
  /* no fully matching pcb found? then look for an unconnected pcb */
  if (pcb == NULL) {
    pcb = uncon_pcb;
  }

  /* Check checksum if this is a match or if it was directed at us. */
  if (pcb != NULL) {
    for_us = 1;
  } else {
    /* Check if packet was for this host (match on IP address): on the
       netif that took it, which (weak host) need not be inp */
    struct netif *accepted = ip_current_netif(ipd);

    if (version == 6) {
      for_us = netif_get_ip6_addr_match(accepted, ip_2_ip6(&dest_ip)) >= 0;
    }
    if (version == 4) {
      for_us = ip4_addr_eq(netif_ip4_addr(accepted), ip_2_ip4(&dest_ip));
    }
  }

  if (for_us) {
    /* a zero checksum means "none" over IPv4 only; IPv6 requires one (and a
       device may well call it good) */
    if (udphdr->chksum == 0) {
      if (version == 6) {
        goto chkerr;
      }
    } else {
      enum dpip_rx_cksum rx = dpip_rx_l4_cksum(p);

      if (rx == DPIP_RX_CKSUM_BAD ||
          (rx == DPIP_RX_CKSUM_UNKNOWN &&
           ip_chksum_pseudo(p, IP_PROTO_UDP, rte_pktmbuf_pkt_len(p),
                            &src_ip, &dest_ip) != 0)) {
        goto chkerr;
      }
    }

    /* Strip UDP header before delivery */
    rte_pktmbuf_adj(p, UDP_HLEN);

    if (pcb != NULL) {
      /* callback */
      if (pcb->recv != NULL) {
        /* now the recv function is responsible for freeing p */
        pcb->recv(pcb->recv_arg, pcb, p, &src_ip, src);
      } else {
        /* no recv function registered? then we have to free the pbuf! */
        rte_pktmbuf_free(p);
        return;
      }
    } else {
      DPIP_DEBUGF(UDP_DEBUG | DPIP_DBG_TRACE, ("udp_input: not for us.\n"));

      /* nobody listens: ICMP port unreachable, unless it was a broadcast
         or multicast datagram */
      if (!broadcast && !ip_addr_ismulticast(&dest_ip)) {
        /* back to the IP header */
        rte_pktmbuf_prepend(p, ip_current_header_tot_len(ipd) + UDP_HLEN);
        if (version == 6) {
          icmp6_dest_unreach(p, ipd, ICMP6_DUR_PORT);
        } else {
          icmp_dest_unreach(p, ICMP_DUR_PORT);
        }
      }
      rte_pktmbuf_free(p);
      UDP_STATS_INC(udp.proterr);
      UDP_STATS_INC(udp.drop);
    }
  } else {
    rte_pktmbuf_free(p);
  }
  return;

chkerr:
  DPIP_DEBUGF(UDP_DEBUG | DPIP_DBG_LEVEL_SERIOUS,
              ("udp_input: UDP datagram discarded due to failing checksum\n"));
  UDP_STATS_INC(udp.chkerr);
  UDP_STATS_INC(udp.drop);
  rte_pktmbuf_free(p);
}

static int
udp_netif_has_ip(struct netif *netif, const ip_addr_t *ip)
{
  return IP_IS_V6(ip) ? netif_get_ip6_addr_match(netif, ip_2_ip6(ip)) >= 0 :
                        ip4_addr_eq(ip_2_ip4(ip), netif_ip4_addr(netif));
}

/* Is the address a pcb is bound to this host's?  Weak host model: the
   netif that owns it need not be the one the route leaves by, as a
   datagram for it is taken on any. */
static int
udp_local_ip_owned(const ip_addr_t *ip, struct netif *out)
{
  struct netif *netif;

  if (udp_netif_has_ip(out, ip)) {
    return 1;
  }
  NETIF_FOREACH(netif) {
    if (udp_netif_has_ip(netif, ip)) {
      return 1;
    }
  }
  return 0;
}

/**
 * @ingroup udp_raw
 * Sends the pbuf p using UDP. The pbuf is not deallocated.
 *
 *
 * @param pcb UDP PCB used to send the data.
 * @param p chain of pbuf's to be sent.
 *
 * The datagram will be sent to the current remote_ip & remote_port
 * stored in pcb. If the pcb is not bound to a port, it will
 * automatically be bound to a random port.
 *
 * @return lwIP error code.
 * - ERR_OK. Successful. No error occurred.
 * - ERR_MEM. Out of memory.
 * - ERR_RTE. Could not find route to destination address.
 * - ERR_VAL. No PCB or PCB is dual-stack
 * - More errors could be returned by lower protocol layers.
 *
 * @see udp_disconnect() udp_sendto()
 */
err_t
udp_send(struct udp_pcb *pcb, struct rte_mbuf *p)
{
  DPIP_ERROR("udp_send: invalid pcb", pcb != NULL, return ERR_ARG);
  DPIP_ERROR("udp_send: invalid pbuf", p != NULL, return ERR_ARG);

  if (IP_IS_ANY_TYPE_VAL(pcb->remote_ip)) {
    return ERR_VAL;
  }

  /* send to the packet using remote ip and port stored in the pcb */
  return udp_sendto(pcb, p, &pcb->remote_ip, pcb->remote_port);
}

/**
 * @ingroup udp_raw
 * Send data to a specified address using UDP.
 *
 * @param pcb UDP PCB used to send the data.
 * @param p chain of pbuf's to be sent.
 * @param dst_ip Destination IP address.
 * @param dst_port Destination UDP port.
 *
 * dst_ip & dst_port are expected to be in the same byte order as in the pcb.
 *
 * If the PCB already has a remote address association, it will
 * be restored after the data is sent.
 *
 * @return lwIP error code (@see udp_send for possible error codes)
 *
 * @see udp_disconnect() udp_send()
 */
err_t
udp_sendto(struct udp_pcb *pcb, struct rte_mbuf *p,
           const ip_addr_t *dst_ip, u16_t dst_port)
{
  struct netif *netif;
  const ip_addr_t *src_ip;
  struct udp_hdr *udphdr;
  struct rte_mbuf *q; /* q will be sent down the stack */
  err_t err;

  DPIP_ERROR("udp_sendto: invalid pcb", pcb != NULL, return ERR_ARG);
  DPIP_ERROR("udp_sendto: invalid pbuf", p != NULL, return ERR_ARG);
  DPIP_ERROR("udp_sendto: invalid dst_ip", dst_ip != NULL, return ERR_ARG);

  if (!IP_ADDR_PCB_VERSION_MATCH(pcb, dst_ip)) {
    return ERR_VAL;
  }

  DPIP_DEBUGF(UDP_DEBUG | DPIP_DBG_TRACE, ("udp_send\n"));

  if (pcb->netif_idx != NETIF_NO_INDEX) {
    netif = netif_get_by_index(pcb->netif_idx);
  } else {
    netif = ip_route(&pcb->local_ip, dst_ip);
  }

  /* no outgoing network interface could be found? */
  if (netif == NULL) {
    DPIP_DEBUGF(UDP_DEBUG | DPIP_DBG_LEVEL_SERIOUS, ("udp_send: No route to "));
    ip_addr_debug_print(UDP_DEBUG | DPIP_DBG_LEVEL_SERIOUS, dst_ip);
    DPIP_DEBUGF(UDP_DEBUG, ("\n"));
    UDP_STATS_INC(udp.rterr);
    return ERR_RTE;
  }

  /* PCB local address is IP_ANY_ADDR or multicast? */
  if (IP_IS_V6(dst_ip)) {
    if (ip6_addr_isany(ip_2_ip6(&pcb->local_ip)) ||
        ip6_addr_ismulticast(ip_2_ip6(&pcb->local_ip))) {
      src_ip = ip6_select_source_address(netif, ip_2_ip6(dst_ip));
      if (src_ip == NULL) {
        return ERR_RTE;
      }
    } else {
      if (!udp_local_ip_owned(&pcb->local_ip, netif)) {
        return ERR_RTE;
      }
      src_ip = &pcb->local_ip;
    }
  } else if (ip4_addr_isany(ip_2_ip4(&pcb->local_ip)) ||
      ip4_addr_ismulticast(ip_2_ip4(&pcb->local_ip))) {
    src_ip = netif_ip_addr4(netif);
  } else {
    if (!udp_local_ip_owned(&pcb->local_ip, netif)) {
      return ERR_RTE;
    }
    src_ip = &pcb->local_ip;
  }

  /* if the PCB is not yet bound to a port, bind it here */
  if (pcb->local_port == 0) {
    DPIP_DEBUGF(UDP_DEBUG | DPIP_DBG_TRACE, ("udp_send: not yet bound to a port, binding now\n"));
    err = udp_bind(pcb, &pcb->local_ip, pcb->local_port);
    if (err != ERR_OK) {
      DPIP_DEBUGF(UDP_DEBUG | DPIP_DBG_TRACE | DPIP_DBG_LEVEL_SERIOUS, ("udp_send: forced port bind failed\n"));
      return err;
    }
  }

  /* still the driver's from an earlier send (a buffered frame), or a
     clone sharing another's buffer: refused before the header goes into
     it, which would corrupt that frame */
  if (rte_mbuf_refcnt_read(p) != 1 || RTE_MBUF_CLONED(p)) {
    return ERR_VAL;
  }
  /* room in the 16-bit IP length (IPv6's leaves out its own header)? */
  if (rte_pktmbuf_pkt_len(p) + UDP_HLEN + (IP_IS_V6(dst_ip) ? 0 : IP_HLEN) > 0xFFFF) {
    return ERR_MEM;
  }
  /* not enough room in p for every header down to a VLAN tag over IPv6? */
  if (rte_pktmbuf_headroom(p) < UDP_HLEN + SIZEOF_ETH_HDR + SIZEOF_VLAN_HDR + IP6_HLEN) {
    q = pbuf_header_chain(p, UDP_HLEN);
    if (q == NULL) {
      DPIP_DEBUGF(UDP_DEBUG | DPIP_DBG_TRACE | DPIP_DBG_LEVEL_SERIOUS, ("udp_send: could not allocate header\n"));
      return ERR_MEM;
    }
  } else {
    rte_pktmbuf_prepend(p, UDP_HLEN);
    /* first pbuf q equals given pbuf */
    q = p;
    DPIP_DEBUGF(UDP_DEBUG, ("udp_send: added header in given pbuf %p\n", (void *)p));
  }
  DPIP_ASSERT("check that first pbuf can hold struct udp_hdr",
              (q->data_len >= sizeof(struct udp_hdr)));
  /* q now represents the packet to be sent */
  udphdr = (struct udp_hdr *)rte_pktmbuf_mtod(q, void *);
  udphdr->src = rte_cpu_to_be_16(pcb->local_port);
  udphdr->dest = rte_cpu_to_be_16(dst_port);
  /* in UDP, 0 checksum means 'no checksum' */
  udphdr->chksum = 0x0000;

  DPIP_DEBUGF(UDP_DEBUG, ("udp_send: sending datagram of length %"U16_F"\n", rte_pktmbuf_pkt_len(q)));
  udphdr->len = rte_cpu_to_be_16(rte_pktmbuf_pkt_len(q));

  /* Checksum is mandatory over IPv6. */
  q->ol_flags &= ~RTE_MBUF_F_TX_L4_MASK;
  if (IP_IS_V6(dst_ip) || (pcb->flags & UDP_FLAGS_NOCHKSUM) == 0) {
    if (!NETIF_CHECKSUM_ENABLED(netif, NETIF_CHECKSUM_GEN_UDP)) {
      ip_tx_cksum_l4(netif, q, IP_PROTO_UDP, UDP_HLEN);	/* the device sums */
    } else {
      u16_t udpchksum;
      udpchksum = ip_chksum_pseudo(q, IP_PROTO_UDP, rte_pktmbuf_pkt_len(q),
                                   src_ip, dst_ip);

      /* chksum zero must become 0xffff, as zero means 'no checksum' */
      if (udpchksum == 0x0000) {
        udpchksum = 0xffff;
      }
      udphdr->chksum = udpchksum;
    }
  }

  DPIP_DEBUGF(UDP_DEBUG, ("udp_send: UDP checksum 0x%04"X16_F"\n", udphdr->chksum));
  /* output to IP */
  NETIF_SET_HINTS(netif, &(pcb->netif_hints));
  err = ip_output_if_src(q, src_ip, dst_ip, pcb->ttl, pcb->tos, IP_PROTO_UDP, netif);
  NETIF_RESET_HINTS(netif);

  if (q != p) {
    pbuf_header_unchain(q, p);
  }

  UDP_STATS_INC(udp.xmit);
  return err;
}

/**
 * @ingroup udp_raw
 * Bind an UDP PCB.
 *
 * @param pcb UDP PCB to be bound with a local address ipaddr and port.
 * @param ipaddr local IP address to bind with. Use IP_ANY_TYPE to
 * bind to all local interfaces.
 * @param port local UDP port to bind with. Use 0 to automatically bind
 * to a random port between UDP_LOCAL_PORT_RANGE_START and
 * UDP_LOCAL_PORT_RANGE_END.
 *
 * ipaddr & port are expected to be in the same byte order as in the pcb.
 *
 * @return lwIP error code.
 * - ERR_OK. Successful. No error occurred.
 * - ERR_USE. The specified ipaddr and port are already bound to by
 * another UDP PCB.
 *
 * @see udp_disconnect()
 */
err_t
udp_bind(struct udp_pcb *pcb, const ip_addr_t *ipaddr, u16_t port)
{
  struct udp_pcb *ipcb;
  ip_addr_t zoned_ipaddr;

  /* Don't propagate NULL pointer (IPv4 ANY) to subsequent functions */
  if (ipaddr == NULL) {
    ipaddr = IP4_ADDR_ANY;
  }

  DPIP_ERROR("udp_bind: invalid pcb", pcb != NULL, return ERR_ARG);

  /* input addresses are zoned: zone a copy before the address-in-use check */
  if (IP_IS_V6(ipaddr) && ip6_addr_lacks_zone(ip_2_ip6(ipaddr), IP6_UNICAST)) {
    ip_addr_copy(zoned_ipaddr, *ipaddr);
    ip6_addr_select_zone(ip_2_ip6(&zoned_ipaddr), ip_2_ip6(&zoned_ipaddr));
    ipaddr = &zoned_ipaddr;
  }

  DPIP_DEBUGF(UDP_DEBUG | DPIP_DBG_TRACE, ("udp_bind(ipaddr = "));
  ip_addr_debug_print(UDP_DEBUG | DPIP_DBG_TRACE, ipaddr);
  DPIP_DEBUGF(UDP_DEBUG | DPIP_DBG_TRACE, (", port = %"U16_F")\n", port));

  /* no port specified? */
  if (port == 0) {
    port = udp_new_port();
    if (port == 0) {
      /* no more ports available in local range */
      DPIP_DEBUGF(UDP_DEBUG, ("udp_bind: out of free UDP ports\n"));
      return ERR_USE;
    }
  } else {
    TAILQ_FOREACH(ipcb, &udp_pcbs, next) {
      if (pcb != ipcb) {
        if ((ipcb->local_port == port) &&
            (((IP_GET_TYPE(&ipcb->local_ip) == IP_GET_TYPE(ipaddr)) &&
            (ip_addr_eq(&ipcb->local_ip, ipaddr) ||
            ip_addr_isany(ipaddr) ||
            ip_addr_isany(&ipcb->local_ip))) ||
            (IP_GET_TYPE(&ipcb->local_ip) == IPADDR_TYPE_ANY) ||
            (IP_GET_TYPE(ipaddr) == IPADDR_TYPE_ANY))) {
          DPIP_DEBUGF(UDP_DEBUG,
                      ("udp_bind: local port %"U16_F" already bound by another pcb\n", port));
          return ERR_USE;
        }
      }
    }
  }

  ip_addr_set_ipaddr(&pcb->local_ip, ipaddr);

  pcb->local_port = port;
  /* not a rebind? (udp_new zeroes the entry) */
  if (pcb->next.tqe_prev == NULL) {
    TAILQ_INSERT_TAIL(&udp_pcbs, pcb, next);
  }
  DPIP_DEBUGF(UDP_DEBUG | DPIP_DBG_TRACE | DPIP_DBG_STATE, ("udp_bind: bound to "));
  ip_addr_debug_print_val(UDP_DEBUG | DPIP_DBG_TRACE | DPIP_DBG_STATE, pcb->local_ip);
  DPIP_DEBUGF(UDP_DEBUG | DPIP_DBG_TRACE | DPIP_DBG_STATE, (", port %"U16_F")\n", pcb->local_port));
  return ERR_OK;
}

/**
 * @ingroup udp_raw
 * Bind an UDP PCB to a specific netif.
 * After calling this function, all packets received via this PCB
 * are guaranteed to have come in via the specified netif, and all
 * outgoing packets will go out via the specified netif.
 *
 * @param pcb UDP PCB to be bound.
 * @param netif netif to bind udp pcb to. Can be NULL.
 */
void
udp_bind_netif(struct udp_pcb *pcb, const struct netif *netif)
{
  if (netif != NULL) {
    pcb->netif_idx = netif_get_index(netif);
  } else {
    pcb->netif_idx = NETIF_NO_INDEX;
  }
}

/**
 * @ingroup udp_raw
 * Sets the remote end of the pcb. This function does not generate any
 * network traffic, but only sets the remote address of the pcb.
 *
 * @param pcb UDP PCB to be connected with remote address ipaddr and port.
 * @param ipaddr remote IP address to connect with.
 * @param port remote UDP port to connect with.
 *
 * @return lwIP error code
 *
 * ipaddr & port are expected to be in the same byte order as in the pcb.
 *
 * The udp pcb is bound to a random local port if not already bound.
 *
 * @see udp_disconnect()
 */
err_t
udp_connect(struct udp_pcb *pcb, const ip_addr_t *ipaddr, u16_t port)
{
  DPIP_ERROR("udp_connect: invalid pcb", pcb != NULL, return ERR_ARG);
  DPIP_ERROR("udp_connect: invalid ipaddr", ipaddr != NULL, return ERR_ARG);

  if (pcb->local_port == 0) {
    err_t err = udp_bind(pcb, &pcb->local_ip, pcb->local_port);
    if (err != ERR_OK) {
      return err;
    }
  }

  ip_addr_set_ipaddr(&pcb->remote_ip, ipaddr);
  if (IP_IS_V6(&pcb->remote_ip) &&
      ip6_addr_lacks_zone(ip_2_ip6(&pcb->remote_ip), IP6_UNICAST)) {
    ip6_addr_select_zone(ip_2_ip6(&pcb->remote_ip), ip_2_ip6(&pcb->local_ip));
  }

  pcb->remote_port = port;
  pcb->flags |= UDP_FLAGS_CONNECTED;

  DPIP_DEBUGF(UDP_DEBUG | DPIP_DBG_TRACE | DPIP_DBG_STATE, ("udp_connect: connected to "));
  ip_addr_debug_print_val(UDP_DEBUG | DPIP_DBG_TRACE | DPIP_DBG_STATE,
                          pcb->remote_ip);
  DPIP_DEBUGF(UDP_DEBUG | DPIP_DBG_TRACE | DPIP_DBG_STATE, (", port %"U16_F")\n", pcb->remote_port));
  return ERR_OK;
}

/**
 * @ingroup udp_raw
 * Remove the remote end of the pcb. This function does not generate
 * any network traffic, but only removes the remote address of the pcb.
 *
 * @param pcb the udp pcb to disconnect.
 */
void
udp_disconnect(struct udp_pcb *pcb)
{
  DPIP_ERROR("udp_disconnect: invalid pcb", pcb != NULL, return);

  /* reset remote address association */
  if (IP_IS_ANY_TYPE_VAL(pcb->local_ip)) {
    ip_addr_copy(pcb->remote_ip, *IP_ANY_TYPE);
  } else {
    ip_addr_set_any(IP_IS_V6_VAL(pcb->remote_ip), &pcb->remote_ip);
  }
  pcb->remote_port = 0;
  /* mark PCB as unconnected */
  pcb->flags &= ~UDP_FLAGS_CONNECTED;
}

/**
 * @ingroup udp_raw
 * Set a receive callback for a UDP PCB.
 * This callback will be called when receiving a datagram for the pcb.
 *
 * @param pcb the pcb for which to set the recv callback
 * @param recv function pointer of the callback function
 * @param recv_arg additional argument to pass to the callback function
 */
void
udp_recv(struct udp_pcb *pcb, udp_recv_fn recv, void *recv_arg)
{
  DPIP_ERROR("udp_recv: invalid pcb", pcb != NULL, return);

  /* remember recv() callback and user data */
  pcb->recv = recv;
  pcb->recv_arg = recv_arg;
}

/**
 * @ingroup udp_raw
 * Removes and deallocates the pcb.
 *
 * @param pcb UDP PCB to be removed. The PCB is removed from the list of
 * UDP PCB's and the data structure is freed from memory.
 *
 * @see udp_new()
 */
void
udp_remove(struct udp_pcb *pcb)
{
  DPIP_ERROR("udp_remove: invalid pcb", pcb != NULL, return);

  /* only bound pcbs are on the list (udp_new zeroes the entry) */
  if (pcb->next.tqe_prev != NULL)
    TAILQ_REMOVE(&udp_pcbs, pcb, next);
  memp_free(MEMP_UDP_PCB, pcb);
}

/**
 * @ingroup udp_raw
 * Creates a new UDP pcb which can be used for UDP communication. The
 * pcb is not active until it has either been bound to a local address
 * or connected to a remote address.
 * @see MEMP_NUM_UDP_PCB
 *
 * @return The UDP PCB which was created. NULL if the PCB data structure
 * could not be allocated.
 *
 * @see udp_remove()
 */
struct udp_pcb *
udp_new(void)
{
  struct udp_pcb *pcb;

  pcb = (struct udp_pcb *)memp_malloc(MEMP_UDP_PCB);
  /* could allocate UDP PCB? */
  if (pcb != NULL) {
    /* initialize PCB to all zeroes */
    memset(pcb, 0, sizeof(struct udp_pcb));
    pcb->ttl = IP_DEFAULT_TTL;
  }
  return pcb;
}

/**
 * @ingroup udp_raw
 * Create a UDP PCB for specific IP type.
 * The pcb is not active until it has either been bound to a local address
 * or connected to a remote address.
 * @see MEMP_NUM_UDP_PCB
 *
 * @param type IP address type, see @ref dpip_ip_addr_type definitions.
 * If you want to listen to IPv4 and IPv6 (dual-stack) packets,
 * supply @ref IPADDR_TYPE_ANY as argument and bind to @ref IP_ANY_TYPE.
 * @return The UDP PCB which was created. NULL if the PCB data structure
 * could not be allocated.
 *
 * @see udp_remove()
 */
struct udp_pcb *
udp_new_ip_type(u8_t type)
{
  struct udp_pcb *pcb;

  pcb = udp_new();
  if (pcb != NULL) {
    IP_SET_TYPE_VAL(pcb->local_ip,  type);
    IP_SET_TYPE_VAL(pcb->remote_ip, type);
  }
  return pcb;
}

/** This function is called from netif.c when address is changed
 *
 * @param old_addr IP address of the netif before change
 * @param new_addr IP address of the netif after change
 */
void udp_netif_ip_addr_changed(const ip_addr_t *old_addr, const ip_addr_t *new_addr)
{
  struct udp_pcb *upcb;

  if (!ip_addr_isany(old_addr) && !ip_addr_isany(new_addr)) {
    TAILQ_FOREACH(upcb, &udp_pcbs, next) {
      /* PCB bound to current local interface address? */
      if (ip_addr_eq(&upcb->local_ip, old_addr)) {
        /* The PCB is bound to the old ipaddr and
         * is set to bound to the new one instead */
        ip_addr_copy(upcb->local_ip, *new_addr);
      }
    }
  }
}
