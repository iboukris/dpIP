/**
 * @file
 * ICMP protocol definitions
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
#ifndef DPIP_HDR_PROT_ICMP_H
#define DPIP_HDR_PROT_ICMP_H

#include "dpip/arch.h"
#include <rte_icmp.h>
#include <rte_ip.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ICMP_ER   0		/* echo reply */
#define ICMP_DUR  3		/* destination unreachable */
#define ICMP_SQ   4		/* source quench */
#define ICMP_RD   5		/* redirect */
#define ICMP_ECHO 8		/* echo */
#define ICMP_TE  11		/* time exceeded */
#define ICMP_PP  12		/* parameter problem */
#define ICMP_TS  13		/* timestamp */
#define ICMP_TSR 14		/* timestamp reply */

#define icmp_hdr rte_icmp_hdr
#define icmp_echo_hdr rte_icmp_hdr

#define ICMPH_TYPE_SET(hdr, t) ((hdr)->icmp_type = (t))

#ifdef __cplusplus
}
#endif
#endif				/* DPIP_HDR_PROT_ICMP_H */
