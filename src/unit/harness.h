/* SPDX-License-Identifier: BSD-3-Clause
 * Unit-test harness: EAL + mbuf pool + dpip_init, a capturing netif, and
 * builders for IPv4/IPv6 packets (UDP, Ethernet/VLAN/ARP framing)
 * to feed the stack as if they had arrived from the wire.
 */
#ifndef DPIP_UNIT_HARNESS_H
#define DPIP_UNIT_HARNESS_H

#include <rte_eal.h>
#include <rte_mempool.h>
#include <rte_mbuf.h>
#include <rte_ip.h>

#include "dpip/opt.h"
#include "dpip/init.h"
#include "dpip/pbuf.h"
#include "dpip/memp.h"
#include "dpip/stats.h"
#include "dpip/netif.h"
#include "dpip/ip.h"
#include "dpip/ip_addr.h"
#include "dpip/err.h"
#include "dpip/prot/ip4.h"
#include "dpip/inet_chksum.h"
#include "dpip/ip6.h"
#include "dpip/ethernet.h"
#include "dpip/prot/ip6.h"
#include "dpip/prot/udp.h"

#include <rte_ether.h>

extern struct rte_mempool *unit_pktmbuf_pool;

/* Cap on outstanding control-block allocations (0 = unlimited), to drive
   the stack's out-of-memory paths. */
extern __thread size_t unit_alloc_limit;
extern __thread size_t unit_alloc_outstanding;

int harness_init(int argc, char **argv);
/* dpip_init() on the calling lcore with the harness's allocator */
int harness_stack_init(void);
unsigned harness_mbufs_in_use(void);

/* A netif whose output is captured instead of transmitted.  The output
   path mimics a real driver: it takes and drops its own reference, so
   mbuf accounting is exercised like in production. */
#define TEST_NETIF_TX_RING 256

struct test_netif {
	struct netif netif;
	ip_addr_t ip;
	ip_addr_t ip6;			/* set by test_netif_add_ip6 */
	u32_t tx_calls;
	u32_t tx_bytes;
	int capture;			/* keep copies of transmitted packets */
	/* offload metadata of the last mbuf handed to the driver (a capture
	   is a copy, without it) */
	uint64_t last_ol_flags;
	u8_t last_l3_len, last_l4_len;
	struct rte_mbuf *tx[TEST_NETIF_TX_RING];
	unsigned tx_head, tx_tail;
	int hold;			/* keep the reference, like a NIC until TX completion */
	int mangle;			/* move the data pointer past the headers, as the
					   TAP PMD's checksum offload does to the mbuf it is
					   handed, shared or not */
	struct rte_mbuf *held[TEST_NETIF_TX_RING];
	unsigned nheld;
	int fail;			/* refuse what is sent (ERR_IF) */
};

/* Add an up, link-up, default netif with the given IPv4 address/mask. */
void test_netif_add(struct test_netif *tn, const char *ip, const char *mask);
/* Give it a (valid, non-tentative) IPv6 address as well. */
void test_netif_add_ip6(struct test_netif *tn, const char *ip6);
void test_netif_remove(struct test_netif *tn);
/* Oldest captured packet (data pointer at the IP header), or NULL. */
struct rte_mbuf *test_netif_pop_tx(struct test_netif *tn);
void test_netif_drop_tx(struct test_netif *tn);
/* Drop the references a holding netif took ("TX completion"). */
void test_netif_release(struct test_netif *tn);

/* ---- packet builders (data pointer at the IP header) ----------------- */

/* "a.b.c.d" or "x::y" into an ip_addr_t with its type set. */
void test_ipaddr(ip_addr_t *a, const char *s);

/* The MAC the simulated peer uses in Ethernet/ARP frames. */
extern const struct rte_ether_addr test_peer_mac;

/* IPv4 or IPv6 (by the type of src) datagram with payload_len bytes of
   payload, *payload pointing at them.  TTL/hop limit 64, checksummed. */
struct rte_mbuf *test_ip_packet(const ip_addr_t *src, const ip_addr_t *dst,
				u8_t proto, u16_t payload_len, void **payload);
/* Rewrite the TTL / hop limit (IPv4: checksum refreshed). */
void test_ip_set_ttl(struct rte_mbuf *p, u8_t ttl);
/* Mark an IPv4 packet as a fragment: offset in bytes. */
void test_ip4_set_frag(struct rte_mbuf *p, u16_t id, u16_t offset, int more, int df);
/* Checksum of the transport payload over the pseudo header (0 when the
   payload carries a valid checksum). */
u16_t test_transport_cksum(struct rte_mbuf *p, u8_t proto, u16_t len,
			   const ip_addr_t *src, const ip_addr_t *dst);
/* An mbuf chain holding len bytes of data (segments of at most 1500
   bytes). */
struct rte_mbuf *test_mbuf_chain(const void *data, u32_t len);
/* IPv4/IPv6 + UDP datagram, UDP checksum filled in. */
struct rte_mbuf *test_udp_packet(const ip_addr_t *src, u16_t sport,
				 const ip_addr_t *dst, u16_t dport,
				 const void *data, u16_t len);
/* Prepend an Ethernet header from test_peer_mac to netif's MAC, with an
   802.1Q tag when vlan != 0; for ethernet_input(). */
struct rte_mbuf *test_eth_frame(struct rte_mbuf *p, const struct netif *netif,
				u16_t ethertype, u16_t vlan);
/* ARP reply "ip is at test_peer_mac" addressed to netif (ARP header first;
   wrap with test_eth_frame). */
struct rte_mbuf *test_arp_reply(const struct netif *netif, const char *ip);
/* IPv6 packet with hop limit 255 carrying an ICMPv6 message (type first):
   a neighbour discovery message as it must arrive, checksum filled in. */
struct rte_mbuf *test_nd_packet(const ip_addr_t *src, const ip_addr_t *dst,
				const void *msg, u16_t len);

/* Hand a packet (data pointer at the IP header, IPv4 or IPv6) to the
   stack as if it arrived on tn.  Consumes p. */
void test_ip_input(struct test_netif *tn, struct rte_mbuf *p);

#endif /* DPIP_UNIT_HARNESS_H */
