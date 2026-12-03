/**
 * @file
 * IPv4 protocol definitions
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
#ifndef DPIP_HDR_PROT_IP4_H
#define DPIP_HDR_PROT_IP4_H

#include "dpip/arch.h"
#include "dpip/ip4_addr.h"
#include <rte_ip4.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ip_hdr rte_ipv4_hdr

/* Size of the IPv4 header. Same as 'sizeof(struct ip_hdr)'. */
#define IP_HLEN 20

#define DPIP_IP_DF 0x4000U	/* don't fragment flag */
#define DPIP_IP_MF 0x2000U	/* more fragments flag */
#define DPIP_IP_OFFMASK 0x1fffU	/* mask for fragmenting bits */

/* Macros to get struct ip_hdr fields: */
#define IPH_V(hdr)     ((hdr)->version_ihl >> 4)
#define IPH_HL(hdr)    ((hdr)->version_ihl & 0x0f)
#define IPH_HL_BYTES(hdr) ((u8_t)(IPH_HL(hdr) * 4))
#define IPH_LEN(hdr)   ((hdr)->total_length)
#define IPH_OFFSET(hdr) ((hdr)->fragment_offset)
#define IPH_TTL(hdr)   ((hdr)->time_to_live)
#define IPH_PROTO(hdr) ((hdr)->next_proto_id)

/* Macros to set struct ip_hdr fields: */
#define IPH_VHL_SET(hdr, v, hl)  ((hdr)->version_ihl = (u8_t)((((v) << 4) | (hl))))
#define IPH_TOS_SET(hdr, tos)    ((hdr)->type_of_service = (tos))
#define IPH_LEN_SET(hdr, len)    ((hdr)->total_length = (len))
#define IPH_ID_SET(hdr, id)      ((hdr)->packet_id = (id))
#define IPH_OFFSET_SET(hdr, off) ((hdr)->fragment_offset = (off))
#define IPH_TTL_SET(hdr, ttl)    ((hdr)->time_to_live = (u8_t)(ttl))
#define IPH_PROTO_SET(hdr, proto) ((hdr)->next_proto_id = (u8_t)(proto))
#define IPH_CHKSUM_SET(hdr, chksum) ((hdr)->hdr_checksum = (chksum))

#ifdef __cplusplus
}
#endif
#endif				/* DPIP_HDR_PROT_IP4_H */
