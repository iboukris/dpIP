/* SPDX-License-Identifier: BSD-3-Clause
 * ethdev netif: the poll loop over a net_ring port (TX loops back to RX).
 */
#include "test.h"
#include "harness.h"

#include <rte_arp.h>
#include <rte_ethdev.h>

#include "dpip/ethdev.h"
#include "dpip/etharp.h"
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

void test_ethdev(void)
{
	RUN_TEST(test_ethdev_remove_from_callback);
}
