#ifndef EXAMPLE_H
#define EXAMPLE_H

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include <stdbool.h>
#include <signal.h>

#include <rte_common.h>
#include <rte_lcore.h>
#include <rte_ether.h>
#include <rte_ethdev.h>
#include <rte_mempool.h>
#include <rte_mbuf.h>

#include <dpip/init.h>
#include <dpip/memp.h>
#include <dpip/pbuf.h>
#include <dpip/netif.h>
#include <dpip/etharp.h>
#include <dpip/tcp.h>
#include <dpip/udp.h>
#include <dpip/raw.h>
#include <dpip/timeouts.h>

#include <dpip/ethernet.h>
#include <dpip/ethdev.h>
#include <dpip/stats.h>

struct tcp_pcb *setup_http_server(int http_port, size_t content_len);
struct tcp_pcb *setup_tcp_echo_server(int tcp_echo_port);
struct tcp_pcb *setup_tcp_proxy_server(int tcp_proxy_port, ip_addr_t tcp_proxy_target,
				       int tcp_proxy_target_port);
struct udp_pcb *setup_udp_proxy_server(int udp_proxy_port, ip_addr_t udp_proxy_target,
				       int udp_proxy_target_port);
struct raw_pcb *setup_raw_echo_server(u8_t proto);
/* Release the UDP proxy's flows (and their pcbs) before dpip_fini(). */
void teardown_udp_proxy_server(void);

#endif /* EXAMPLE_H */
