/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2022 Kenichi Yasukata
 * Copyright (c) 2025 Isaac Boukris
 * Copyright (c) 2025 Hagit Levit
 */

#include "example.h"

#include <ctype.h>
#include <errno.h>

#define NUM_SLOT 256U
#define MEMPOOL_CACHE_SIZE 256U
#define PORT_ID 0
#define QUEUE_ID 0

static volatile sig_atomic_t stop;

static void sig_handler(int num)
{
	(void)num;
	stop = 1;	/* the poll loop exits and tears down in order */
}

static void __attribute__((noreturn, format(printf, 1, 2))) die(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	exit(EXIT_FAILURE);
}

/* ---- configuration: every setting comes from the environment ---------- */

static const char *env_required(const char *name)
{
	const char *v = getenv(name);

	if (v == NULL || *v == '\0')
		die("missing environment variable %s", name);
	return v;
}

/* name as an unsigned number in [min, max]; dflt when unset */
static unsigned long env_uint(const char *name, unsigned long min,
			      unsigned long max, unsigned long dflt)
{
	const char *v = getenv(name);
	unsigned long n;
	char *end;

	if (v == NULL || *v == '\0')
		return dflt;
	errno = 0;
	n = strtoul(v, &end, 10);
	/* digits only: strtoul would take a sign and leading blanks */
	if (errno != 0 || *end != '\0' || !isdigit((unsigned char)*v) ||
	    n < min || n > max)
		die("%s=%s is not a number in %lu..%lu", name, v, min, max);
	return n;
}

static u16_t env_port(const char *name)
{
	env_required(name);
	return (u16_t)env_uint(name, 1, 65535, 0);	/* 0 would be ephemeral */
}

static void env_ip4(const char *name, ip4_addr_t *addr)
{
	const char *v = env_required(name);

	if (!ip4addr_aton(v, addr))
		die("%s=%s is not an IPv4 address", name, v);
}

static void env_ip6(const char *name, ip6_addr_t *addr)
{
	const char *v = env_required(name);

	if (!ip6addr_aton(v, addr))
		die("%s=%s is not an IPv6 address", name, v);
}

static void env_ip(const char *name, ip_addr_t *addr)
{
	const char *v = env_required(name);

	if (!ipaddr_aton(v, addr))
		die("%s=%s is not an IP address", name, v);
}

/* ---- setup ------------------------------------------------------------- */

static struct rte_mempool *port_init(uint16_t port, bool cksum_offload)
{
	struct rte_eth_conf conf = { 0 };
	struct rte_eth_dev_info info;
	uint16_t nb_rxd = NUM_SLOT, nb_txd = NUM_SLOT;
	struct rte_mempool *pool;
	int socket = rte_eth_dev_socket_id(port);

	pool = rte_pktmbuf_pool_create("mbuf_pool",
				       RTE_MAX(nb_rxd + nb_txd + DPIP_ETHDEV_BURST +
					       MEMPOOL_CACHE_SIZE, 12288U),
				       MEMPOOL_CACHE_SIZE, 0,
				       RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());
	if (pool == NULL)
		die("rte_pktmbuf_pool_create: %s", rte_strerror(rte_errno));
	if (rte_eth_dev_info_get(port, &info) != 0)
		die("cannot query port %u", port);
	/* the stack transmits mbuf chains (fragments, headers chained in front
	   of a payload): a PMD's single-segment fast path would truncate them */
	conf.txmode.offloads = info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MULTI_SEGS;
	/* netif_add_ethdev() refuses it, and octeontx's queue default has it */
	info.default_txconf.offloads &= ~RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;
	if (cksum_offload) {
		/* whatever of these the device does (netif_add_ethdev() sees) */
		conf.txmode.offloads |= info.tx_offload_capa &
			(RTE_ETH_TX_OFFLOAD_IPV4_CKSUM | RTE_ETH_TX_OFFLOAD_TCP_CKSUM |
			 RTE_ETH_TX_OFFLOAD_UDP_CKSUM);
		conf.rxmode.offloads = info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_CHECKSUM;
		printf("checksum offload: tx 0x%" PRIx64 " rx 0x%" PRIx64 "\n",
		       conf.txmode.offloads, conf.rxmode.offloads);
	}
	if (rte_eth_dev_configure(port, 1, 1, &conf) != 0 ||
	    rte_eth_dev_adjust_nb_rx_tx_desc(port, &nb_rxd, &nb_txd) != 0 ||
	    rte_eth_rx_queue_setup(port, QUEUE_ID, nb_rxd, socket,
				   &info.default_rxconf, pool) != 0 ||
	    rte_eth_tx_queue_setup(port, QUEUE_ID, nb_txd, socket,
				   &info.default_txconf) != 0 ||
	    rte_eth_dev_start(port) != 0)
		die("cannot set up port %u", port);
	/* the stack drops other hosts' frames itself: a port that cannot
	   do this still serves */
	if (rte_eth_promiscuous_enable(port) != 0)
		printf("port %u: promiscuous mode not available\n", port);
	return pool;
}

/* IPv4 address and a link-local plus a static IPv6 address, then up */
static void netif_configure(struct netif *netif, const ip4_addr_t *addr,
			    const ip4_addr_t *mask, const ip4_addr_t *gw,
			    const ip6_addr_t *addr6)
{
	netif_create_ip6_linklocal_address(netif, 1);
	netif_set_addr(netif, addr, mask, gw);
	if (netif_add_ip6_address(netif, addr6, NULL) != ERR_OK)
		die("netif_add_ip6_address failed");
	netif_set_link_up(netif);
	netif_set_up(netif);
}

int main(int argc, char **argv)
{
	struct netif netif, vlan_netif;
	ip4_addr_t addr, mask, gw, vaddr, vmask;
	ip6_addr_t addr6, vaddr6;
	ip_addr_t tcp_proxy_target, udp_proxy_target;
	u16_t http_port, tcp_echo_port, tcp_proxy_port, udp_proxy_port;
	u16_t tcp_proxy_target_port, udp_proxy_target_port, vlan_id;
	struct dpip_config config = { 0 };
	struct rte_mempool *pool;
	size_t content_len;
	unsigned in_use, mbufs;

	setbuf(stdout, NULL);
	if (signal(SIGINT, sig_handler) == SIG_ERR ||
	    signal(SIGQUIT, sig_handler) == SIG_ERR ||
	    signal(SIGTERM, sig_handler) == SIG_ERR)
		die("signal: %s", strerror(errno));

	env_ip4("DPIP_IP4_ADDR", &addr);
	env_ip4("DPIP_IP4_MASK", &mask);
	env_ip4("DPIP_IP4_GW", &gw);
	env_ip6("DPIP_IP6_ADDR", &addr6);
	content_len = env_uint("CONTENT_LEN", 0, SIZE_MAX, 1);
	config.max_control_blocks = env_uint("DPIP_MAX_PCBS", 0, UINT_MAX, 16384);
	vlan_id = (u16_t)env_uint("DPIP_VLAN_ID", 0, 4094, 0);
	if (vlan_id != 0) {
		env_ip4("DPIP_VLAN_IP4_ADDR", &vaddr);
		env_ip4("DPIP_VLAN_IP4_MASK", &vmask);
		env_ip6("DPIP_VLAN_IP6_ADDR", &vaddr6);
	}
	http_port = env_port("HTTP_PORT");
	tcp_echo_port = env_port("TCP_ECHO_PORT");
	tcp_proxy_port = env_port("TCP_PROXY_PORT");
	env_ip("TCP_PROXY_TARGET", &tcp_proxy_target);
	tcp_proxy_target_port = env_port("TCP_PROXY_TARGET_PORT");
	udp_proxy_port = env_port("UDP_PROXY_PORT");
	env_ip("UDP_PROXY_TARGET", &udp_proxy_target);
	udp_proxy_target_port = env_port("UDP_PROXY_TARGET_PORT");

	if (rte_eal_init(argc, argv) < 0)
		die("rte_eal_init: %s", rte_strerror(rte_errno));
	if (rte_eth_dev_count_avail() != 1)
		die("exactly one port expected, %u available", rte_eth_dev_count_avail());
	pool = port_init(PORT_ID, env_uint("DPIP_CKSUM_OFFLOAD", 0, 1, 1) != 0);

	config.pktmbuf_pool = pool;
	if (dpip_init(&config) != 0)
		die("dpip_init failed");
	if (netif_add_ethdev(&netif, PORT_ID, QUEUE_ID) == NULL)
		die("netif_add_ethdev failed");
	netif_configure(&netif, &addr, &mask, &gw, &addr6);
	netif_set_default(&netif);
	if (vlan_id != 0) {
		/* the servers bind to IP_ANY_TYPE, so they serve it too */
		if (netif_add_vlan(&vlan_netif, &netif, vlan_id) == NULL)
			die("netif_add_vlan failed");
		netif_configure(&vlan_netif, &vaddr, &vmask, NULL, &vaddr6);
	}
	ip_set_forwarding(env_uint("DPIP_FORWARD", 0, ULONG_MAX, 0) != 0);
	if (getenv("DPIP_TCP_CC") != NULL &&
	    tcp_set_default_congestion_control(getenv("DPIP_TCP_CC")) != ERR_OK)
		die("DPIP_TCP_CC=%s: no such congestion control", getenv("DPIP_TCP_CC"));
	fprintf(stdout, "TCP congestion control: %s\n", tcp_get_default_congestion_control());

	if (setup_http_server(http_port, content_len) == NULL ||
	    setup_tcp_echo_server(tcp_echo_port) == NULL ||
	    setup_tcp_proxy_server(tcp_proxy_port, tcp_proxy_target,
				   tcp_proxy_target_port) == NULL ||
	    setup_udp_proxy_server(udp_proxy_port, udp_proxy_target,
				   udp_proxy_target_port) == NULL ||
	    setup_raw_echo_server(253) == NULL)
		die("cannot start the servers");
	printf("-- servers started --\n");

	while (!stop) {
		netif_ethdev_poll(&netif);
		sys_check_timeouts();
	}

	/* dpip_fini() aborts what is left, the RSTs go out as the netif
	   goes; the application's own per-flow state goes first */
	teardown_udp_proxy_server();
	dpip_fini();
	stats_display();
	in_use = dpip_control_blocks_in_use();
	rte_eth_dev_stop(PORT_ID);
	rte_eth_dev_close(PORT_ID);
	/* everything must be back in the pool now; tests/run.sh checks */
	mbufs = rte_mempool_in_use_count(pool);
	printf("mbuf pool in use: %u / %u\n", mbufs,
	       mbufs + rte_mempool_avail_count(pool));
	printf("control blocks in use: %u / %u\n", in_use,
	       config.max_control_blocks);
	rte_eal_cleanup();
	return mbufs != 0 || in_use != 0;
}
