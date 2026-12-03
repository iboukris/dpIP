/**
 * @file
 *
 * IPv6 addresses.
 */

/*
 * Copyright (c) 2010 Inico Technologies Ltd.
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
 * Author: Ivan Delamer <delamer@inicotech.com>
 *
 * Functions for handling IPv6 addresses.
 *
 * Please coordinate changes and requests with Ivan Delamer
 * <delamer@inicotech.com>
 */

#include "dpip/opt.h"

#include "dpip/ip_addr.h"
#include "dpip/netif.h"

#include <string.h>
#include <arpa/inet.h>

#include "dpip/ip4_addr.h"

/* used by IP6_ADDR_ANY(6) in ip6_addr.h */
const ip_addr_t ip6_addr_any = IPADDR6_INIT(0ul, 0ul, 0ul, 0ul);

int ip6addr_aton(const char *cp, ip6_addr_t *addr)
{
	ip6_addr_t tmp_addr;
	const char *percent;
	const char *addr_str = cp;
	char scope_stripped[INET6_ADDRSTRLEN];

	percent = strchr(cp, '%');
	if (percent) {
		size_t addrlen = (size_t)(percent - cp);
		if (addrlen >= sizeof(scope_stripped)) {
			return 0;
		}
		memcpy(scope_stripped, cp, addrlen);
		scope_stripped[addrlen] = '\0';
		addr_str = scope_stripped;
	}

	if (!addr) {
		addr = &tmp_addr;
	}

	if (inet_pton(AF_INET6, addr_str, addr) != 1) {
		return 0;
	}

	ip6_addr_clear_zone(addr);
	if (percent && percent[1]) {
		struct netif *netif = netif_find(percent + 1);
		if (netif) {
			ip6_addr_assign_zone(addr, IP6_UNKNOWN, netif);
		}
	}
	return 1;
}

char *ip6addr_ntoa(const ip6_addr_t *addr)
{
	static __thread char str[INET6_ADDRSTRLEN];
	return ip6addr_ntoa_r(addr, str, INET6_ADDRSTRLEN);
}

char *ip6addr_ntoa_r(const ip6_addr_t *addr, char *buf, int buflen)
{
	if (inet_ntop(AF_INET6, addr, buf, (socklen_t)buflen) == NULL) {
		return NULL;
	}
	return buf;
}
