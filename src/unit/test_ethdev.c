/* SPDX-License-Identifier: BSD-3-Clause
 * ethdev netif: the poll loop over a net_ring port (TX loops back to RX).
 */
#include "test.h"
#include "harness.h"

#include <rte_arp.h>
#include <rte_ethdev.h>

#include "dpip/ethdev.h"
#include "dpip/etharp.h"
#include "dpip/raw.h"
#include "dpip/udp.h"
#include "dpip/priv/nd6_priv.h"
#include "dpip/prot/icmp.h"
#include "dpip/prot/icmp6.h"

#define RING_PORT "net_ring_unit"

static void remove_netif_recv(void *arg, struct udp_pcb *pcb,
			      struct rte_mbuf *p, const ip_addr_t *addr,
			      u16_t port)
{
	(void)pcb; (void)addr; (void)port;
	rte_pktmbuf_free(p);
	netif_remove(arg);
}

/* A started net_ring port with an up netif on it, 192.168.7.1/24 and
   fc00:7::1; nothing left in the ring. */
static int ring_netif_add(struct netif *netif, uint16_t *port)
{
	struct rte_eth_conf conf = { 0 };
	struct rte_eth_dev_info info;
	struct rte_mbuf *rx[2];
	ip4_addr_t a, m;
	ip_addr_t a6;

	if (rte_dev_probe(RING_PORT) != 0 ||
	    rte_eth_dev_get_port_by_name(RING_PORT, port) != 0 ||
	    rte_eth_dev_info_get(*port, &info) != 0)
		return -1;
	conf.txmode.offloads = info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MULTI_SEGS;
	if (rte_eth_dev_configure(*port, 1, 1, &conf) != 0 ||
	    rte_eth_rx_queue_setup(*port, 0, 64, SOCKET_ID_ANY, NULL, unit_pktmbuf_pool) != 0 ||
	    rte_eth_tx_queue_setup(*port, 0, 64, SOCKET_ID_ANY, NULL) != 0 ||
	    rte_eth_dev_start(*port) != 0 ||
	    netif_add_ethdev(netif, *port, 0) != netif)
		return -1;
	ip4addr_aton("192.168.7.1", &a);
	ip4addr_aton("255.255.255.0", &m);
	netif_set_addr(netif, &a, &m, &a);
	test_ipaddr(&a6, "fc00:7::1");
	netif_add_ip6_address(netif, ip_2_ip6(&a6), NULL);
	netif_set_link_up(netif);
	netif_set_up(netif);
	netif_ethdev_flush(netif);	/* the gratuitous ARP */
	rte_pktmbuf_free_bulk(rx, rte_eth_rx_burst(*port, 0, rx, 2));
	return 0;
}

static int ring_port_remove(uint16_t port)
{
	rte_eth_dev_stop(port);
	return rte_eal_hotplug_remove("vdev", RING_PORT);
}

/* A receive callback removes the netif mid-burst: the ARP request behind
   its datagram must not reach the removed netif, whose driver is gone. */
static void test_ethdev_remove_from_callback(void)
{
	struct netif netif;
	struct udp_pcb *pcb;
	struct rte_mbuf *rx[2], *p;
	ip_addr_t local, peer;
	uint16_t port;

	TEST_ASSERT_EQ(ring_netif_add(&netif, &port), 0, "ring port and netif");
	test_ipaddr(&local, "192.168.7.1");
	test_ipaddr(&peer, "192.168.7.2");
	pcb = udp_new();
	TEST_ASSERT_EQ(udp_bind(pcb, IP4_ADDR_ANY, 7), ERR_OK, "bind");
	udp_recv(pcb, remove_netif_recv, &netif);

	rx[0] = test_eth_frame(test_udp_packet(&peer, 1000, &local, 7, "x", 1),
			       &netif, RTE_ETHER_TYPE_IPV4, 0);
	p = test_arp_reply(&netif, "192.168.7.2");
	rte_pktmbuf_mtod(p, struct rte_arp_hdr *)->arp_opcode =
	    rte_cpu_to_be_16(RTE_ARP_OP_REQUEST);
	rx[1] = test_eth_frame(p, &netif, RTE_ETHER_TYPE_ARP, 0);
	TEST_ASSERT_EQ(rte_eth_tx_burst(port, 0, rx, 2), 2, "inject");
	TEST_ASSERT_EQ(netif_ethdev_poll(&netif), 2, "burst received");
	TEST_ASSERT(netif.state == NULL, "netif removed");
	TEST_ASSERT_EQ(rte_eth_rx_burst(port, 0, rx, 2), 0, "no ARP reply");

	udp_remove(pcb);
	TEST_ASSERT_EQ(ring_port_remove(port), 0, "port removed");
}

static u8_t remove_netif_raw_recv(void *arg, struct raw_pcb *pcb,
				  struct rte_mbuf *p, const ip_addr_t *addr)
{
	(void)pcb; (void)p; (void)addr;
	netif_remove(arg);
	return 0;	/* not eaten: the stack goes on with the packet */
}

/* A RAW callback sees an echo request first, removes the netif and leaves
   the packet to the stack: no reply through the removed netif, and no
   neighbor looked up on it. */
static void remove_from_raw_callback(const char *local_s, const char *peer_s)
{
	unsigned mbufs = harness_mbufs_in_use();
	size_t blocks = unit_alloc_outstanding;
	struct netif netif;
	struct raw_pcb *pcb;
	struct rte_mbuf *rx[2], *p;
	struct eth_addr *eth;
	const ip4_addr_t *ip;
	ip_addr_t local, peer;
	uint16_t port;
	u8_t *icmp;
	int v6, i;

	TEST_ASSERT_EQ(ring_netif_add(&netif, &port), 0, "ring port and netif");
	test_ipaddr(&local, local_s);
	test_ipaddr(&peer, peer_s);
	v6 = IP_IS_V6(&local);
	pcb = raw_new_ip_type(IPADDR_TYPE_ANY, v6 ? IP6_NEXTH_ICMP6 : IP_PROTO_ICMP);
	raw_bind(pcb, IP_ANY_TYPE);
	raw_recv(pcb, remove_netif_raw_recv, &netif);

	p = test_ip_packet(&peer, &local, pcb->protocol, 8, (void **)&icmp);
	memset(icmp, 0, 8);
	icmp[0] = v6 ? ICMP6_TYPE_EREQ : ICMP_ECHO;
	*(u16_t *)(icmp + 2) = v6 ? test_transport_cksum(p, IP6_NEXTH_ICMP6, 8, &peer, &local) :
				    (u16_t)~rte_raw_cksum(icmp, 8);
	rx[0] = test_eth_frame(p, &netif, v6 ? RTE_ETHER_TYPE_IPV6 : RTE_ETHER_TYPE_IPV4, 0);
	TEST_ASSERT_EQ(rte_eth_tx_burst(port, 0, rx, 1), 1, "inject");
	TEST_ASSERT_EQ(netif_ethdev_poll(&netif), 1, "received");
	TEST_ASSERT(netif.state == NULL, "netif removed");
	TEST_ASSERT_EQ(rte_eth_rx_burst(port, 0, rx, 2), 0, "nothing transmitted");
	TEST_ASSERT(etharp_find_addr(&netif, ip_2_ip4(&peer), &eth, &ip) < 0, "no ARP entry");
	for (i = 0; i < DPIP_ND6_NUM_NEIGHBORS; i++)
		TEST_ASSERT(neighbor_cache[i].state == ND6_NO_ENTRY || neighbor_cache[i].netif != &netif,
			    "no neighbor entry");

	raw_remove(pcb);
	TEST_ASSERT_EQ(ring_port_remove(port), 0, "port removed");
	/* a pending entry would hold the reply and a queue block */
	TEST_ASSERT_EQ(harness_mbufs_in_use(), mbufs, "no mbuf held");
	TEST_ASSERT_EQ(unit_alloc_outstanding, blocks, "no control block held");
}

static void test_ethdev_remove_from_raw_callback_ipv4(void)
{
	remove_from_raw_callback("192.168.7.1", "192.168.7.2");
}

static void test_ethdev_remove_from_raw_callback_ipv6(void)
{
	remove_from_raw_callback("fc00:7::1", "fc00:7::2");
}

void test_ethdev(void)
{
	RUN_TEST(test_ethdev_remove_from_callback);
	RUN_TEST(test_ethdev_remove_from_raw_callback_ipv4);
	RUN_TEST(test_ethdev_remove_from_raw_callback_ipv6);
}
