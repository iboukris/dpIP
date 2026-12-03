/**
 * @file
 * UDP API, called on the lcore that owns the instance (as everything
 * in the stack: there is no locking)<br>
 * See also @ref udp_raw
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
#ifndef DPIP_HDR_UDP_H
#define DPIP_HDR_UDP_H

#include "dpip/opt.h"

#include <sys/queue.h>

#include "dpip/pbuf.h"
#include "dpip/netif.h"
#include "dpip/ip_addr.h"
#include "dpip/ip.h"
#include "dpip/err.h"
#include "dpip/prot/udp.h"

#ifdef __cplusplus
extern "C" {
#endif

#define UDP_FLAGS_NOCHKSUM       0x01U	/* IPv4: send without a checksum */
#define UDP_FLAGS_CONNECTED      0x04U

struct udp_pcb;

/** Function prototype for udp pcb receive callback functions.  p is the
 * callback's to free; addr is valid during the call only, port is in host
 * byte order.
 *
 * @param arg user supplied argument (udp_pcb.recv_arg)
 * @param pcb the udp_pcb which received data
 * @param p the packet buffer that was received, or NULL: an ICMP error
 *          (destination unreachable of any code, time exceeded, parameter
 *          problem) quoting a datagram this connected pcb sent arrived
 *          (RFC 1122 4.1.3.3); the type is not passed and most are
 *          transient; addr/port then name the datagram's destination
 * @param addr the remote IP address from which the packet was received
 * @param port the remote port from which the packet was received
 */
typedef void (*udp_recv_fn)(void *arg, struct udp_pcb *pcb, struct rte_mbuf *p,
    const ip_addr_t *addr, u16_t port);

/** the UDP protocol control block */
struct udp_pcb {
  ip_addr_t local_ip;
  ip_addr_t remote_ip;
  u8_t netif_idx;
  u8_t tos;
  u8_t ttl;
  struct netif_hint netif_hints;

  TAILQ_ENTRY(udp_pcb) next;

  u8_t flags;
  u16_t local_port, remote_port;


  udp_recv_fn recv;
  void *recv_arg;
};

TAILQ_HEAD(udp_pcb_list, udp_pcb);

/* This instance's UDP pcbs */
extern __thread struct udp_pcb_list udp_pcbs;

/* The application interface.  Sending: p's data is the payload; headers
   are prepended into its headroom (or into an mbuf of their own when it
   has too little) and the frame may still be in the driver's hands when the
   call returns, so afterwards the caller owns p only to free it.  Sending
   one payload twice takes two mbufs (pbuf_clone()); a p the driver still
   holds, or an rte_pktmbuf_clone() sharing another's buffer, is refused
   with ERR_VAL. */
struct udp_pcb * udp_new        (void);
struct udp_pcb * udp_new_ip_type(u8_t type);
void             udp_remove     (struct udp_pcb *pcb);
err_t            udp_bind       (struct udp_pcb *pcb, const ip_addr_t *ipaddr,
                                 u16_t port);
void             udp_bind_netif (struct udp_pcb *pcb, const struct netif* netif);
err_t            udp_connect    (struct udp_pcb *pcb, const ip_addr_t *ipaddr,
                                 u16_t port);
void             udp_disconnect (struct udp_pcb *pcb);
void             udp_recv       (struct udp_pcb *pcb, udp_recv_fn recv,
                                 void *recv_arg);
err_t            udp_sendto     (struct udp_pcb *pcb, struct rte_mbuf *p,
                                 const ip_addr_t *dst_ip, u16_t dst_port);
err_t            udp_send       (struct udp_pcb *pcb, struct rte_mbuf *p);

/* The following functions are the lower layer interface to UDP. */
void             udp_input      (struct rte_mbuf *p, struct netif *inp, struct ip_data *ipd);
void             udp_icmp_unreach(const ip_addr_t *local, u16_t local_port,
                                  const ip_addr_t *remote, u16_t remote_port);

void             udp_init       (void);
void             udp_fini       (void);

void udp_netif_ip_addr_changed(const ip_addr_t* old_addr, const ip_addr_t* new_addr);

#ifdef __cplusplus
}
#endif

#endif /* DPIP_HDR_UDP_H */
