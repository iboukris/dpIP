/**
 * @file
 * This is the IPv4 address tools implementation.
 *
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

#include "dpip/ip_addr.h"
#include "dpip/netif.h"

#include <arpa/inet.h>

/* used by IP4_ADDR_ANY in ip_addr.h */
const ip_addr_t ip_addr_any = IPADDR4_INIT(IPADDR_ANY);

/* addr may be NULL: only whether cp parses */
int ip4addr_aton(const char *cp, ip4_addr_t *addr)
{
	ip4_addr_t a;

	if (inet_pton(AF_INET, cp, &a.addr) != 1)
		return 0;
	if (addr != NULL)
		*addr = a;
	return 1;
}

char *ip4addr_ntoa(const ip4_addr_t *addr)
{
	static __thread char buf[IP4ADDR_STRLEN_MAX];
	return ip4addr_ntoa_r(addr, buf, IP4ADDR_STRLEN_MAX);
}

char *ip4addr_ntoa_r(const ip4_addr_t *addr, char *buf, int buflen)
{
	if (inet_ntop(AF_INET, &addr->addr, buf, (socklen_t)buflen) == NULL) {
		return NULL;
	}
	return buf;
}

u8_t ip4_addr_isbroadcast_u32(u32_t addr, const struct netif *netif)
{
	u32_t mask;

	if (addr == (u32_t)RTE_BE32(IPADDR_BROADCAST) || addr == (u32_t)RTE_BE32(IPADDR_ANY))
		return 1;
	if (netif == NULL || !(netif->flags & NETIF_FLAG_BROADCAST) ||
	    addr == ip4_addr_get_u32(netif_ip4_addr(netif)))
		return 0;
	mask = ip4_addr_get_u32(netif_ip4_netmask(netif));
	if (mask == (u32_t)RTE_BE32(0xfffffffeUL))
		return 0;	/* RFC 3021: a /31 has no directed broadcast */
	/* on our subnet, host part all ones */
	return (addr & mask) == (ip4_addr_get_u32(netif_ip4_addr(netif)) & mask) &&
	       (addr & ~mask) == ((u32_t)RTE_BE32(IPADDR_BROADCAST) & ~mask);
}
