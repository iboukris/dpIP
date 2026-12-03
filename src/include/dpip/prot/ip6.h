/**
 * @file
 * IPv6 protocol definitions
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
#ifndef DPIP_HDR_PROT_IP6_H
#define DPIP_HDR_PROT_IP6_H

#include "dpip/arch.h"
#include "dpip/ip6_addr.h"
#include <rte_ip6.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IP6_MIN_MTU_LENGTH 1280

/** This is the packed version of ip6_addr_t,
    used in network headers that are itself packed */
PACK_STRUCT_BEGIN struct ip6_addr_packed {
	PACK_STRUCT_FIELD(u32_t addr[4]);
} PACK_STRUCT_STRUCT;
 PACK_STRUCT_END
typedef struct ip6_addr_packed ip6_addr_p_t;

#define IP6_HLEN 40

#define IP6_NEXTH_HOPBYHOP  0
#define IP6_NEXTH_TCP       6
#define IP6_NEXTH_UDP       17
#define IP6_NEXTH_ROUTING   43
#define IP6_NEXTH_FRAGMENT  44
#define IP6_NEXTH_ICMP6     58
#define IP6_NEXTH_NONE      59
#define IP6_NEXTH_DESTOPTS  60

#define dpip_ip6_hdr rte_ipv6_hdr

#define IP6HDR_SRC(h)  (*(ip6_addr_p_t *)__extension__((void *)&(h)->src_addr))
#define IP6HDR_DEST(h) (*(ip6_addr_p_t *)__extension__((void *)&(h)->dst_addr))

#define IP6H_V(hdr)     ((rte_be_to_cpu_32((hdr)->vtc_flow) >> 28) & 0x0f)
#define IP6H_PLEN(hdr)  rte_be_to_cpu_16((hdr)->payload_len)
#define IP6H_NEXTH(hdr) ((hdr)->proto)
#define IP6H_HOPLIM(hdr) ((hdr)->hop_limits)

#define IP6H_VTCFL_SET(hdr, v, tc, fl) ((hdr)->vtc_flow = rte_cpu_to_be_32((((u32_t)(v)) << 28) | (((u32_t)(tc)) << 20) | (fl)))
#define IP6H_PLEN_SET(hdr, plen)       ((hdr)->payload_len = rte_cpu_to_be_16(plen))
#define IP6H_NEXTH_SET(hdr, nexth)     ((hdr)->proto = (nexth))
#define IP6H_HOPLIM_SET(hdr, hl)       ((hdr)->hop_limits = (u8_t)(hl))

/* ipv6 extended options header */
#define IP6_PAD1_OPTION             0
#define IP6_OPT_HLEN 2
/* Routing header */
 PACK_STRUCT_BEGIN struct ip6_rout_hdr {
	PACK_STRUCT_FLD_8(u8_t _nexth);
	/* in 8-byte units, not counting the first 8 */
	PACK_STRUCT_FLD_8(u8_t _hlen);
	PACK_STRUCT_FIELD(u8_t _routing_type);
	PACK_STRUCT_FIELD(u8_t _segments_left);
} PACK_STRUCT_STRUCT;
 PACK_STRUCT_END
#define IP6_ROUT_NEXTH(hdr) ((hdr)->_nexth)
#define IP6_ROUT_TYPE(hdr) ((hdr)->_routing_type)
#define IP6_ROUT_SEG_LEFT(hdr) ((hdr)->_segments_left)
/* Fragment header. */
#define IP6_FRAG_OFFSET_MASK    0xfff8
#define IP6_FRAG_MORE_FLAG      0x0001
 PACK_STRUCT_BEGIN struct ip6_frag_hdr {
	/* next header */
	PACK_STRUCT_FLD_8(u8_t _nexth);
	/* reserved */
	PACK_STRUCT_FLD_8(u8_t reserved);
	/* fragment offset */
	PACK_STRUCT_FIELD(u16_t _fragment_offset);
	/* fragmented packet identification */
	PACK_STRUCT_FIELD(u32_t _identification);
} PACK_STRUCT_STRUCT;
 PACK_STRUCT_END
#define IP6_FRAG_NEXTH(hdr) ((hdr)->_nexth)
#define IP6_FRAG_MBIT(hdr) (rte_be_to_cpu_16((hdr)->_fragment_offset) & 0x1)
#ifdef __cplusplus
}
#endif
#endif				/* DPIP_HDR_PROT_IP6_H */
