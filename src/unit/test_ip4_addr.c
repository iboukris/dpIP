/* SPDX-License-Identifier: BSD-3-Clause
 * IPv4 address helpers (pure functions, no packets).
 */
#include "test.h"
#include "harness.h"

#include "dpip/ip4_addr.h"

static void test_ip4_addr_classify(void)
{
	ip4_addr_t a;

	a.addr = RTE_BE32(IPADDR_BROADCAST);
	TEST_ASSERT(ip4_addr_isbroadcast(&a, NULL), "255.255.255.255 broadcast");
	a.addr = RTE_BE32(IPADDR_ANY);
	TEST_ASSERT(ip4_addr_isbroadcast(&a, NULL), "0.0.0.0 counts as broadcast");
	TEST_ASSERT(ip4_addr_isany(&a), "0.0.0.0 is any");
	IP4_ADDR(&a, 192, 168, 1, 1);
	TEST_ASSERT(!ip4_addr_isbroadcast(&a, NULL), "unicast not broadcast");
	{
		/* directed broadcast: the subnet's all-ones host address */
		struct netif n;
		ip4_addr_t b;

		memset(&n, 0, sizeof(n));
		n.flags = NETIF_FLAG_BROADCAST;
		IP4_ADDR(ip_2_ip4(&n.ip_addr), 192, 168, 1, 1);
		IP4_ADDR(ip_2_ip4(&n.netmask), 255, 255, 255, 0);
		IP4_ADDR(&b, 192, 168, 1, 255);
		TEST_ASSERT(ip4_addr_isbroadcast(&b, &n), "192.168.1.255 is the subnet broadcast");
		IP4_ADDR(&b, 192, 168, 2, 255);
		TEST_ASSERT(!ip4_addr_isbroadcast(&b, &n), "another subnet's is not");
		TEST_ASSERT(!ip4_addr_isbroadcast(&a, &n), "our own address is not");
		IP4_ADDR(ip_2_ip4(&n.ip_addr), 10, 0, 0, 0);
		IP4_ADDR(ip_2_ip4(&n.netmask), 255, 255, 255, 254);
		IP4_ADDR(&b, 10, 0, 0, 1);
		TEST_ASSERT(!ip4_addr_isbroadcast(&b, &n), "a /31 peer is not broadcast (RFC 3021)");
	}
	TEST_ASSERT(!ip4_addr_isany(&a), "unicast not any");
	TEST_ASSERT(!ip4_addr_ismulticast(&a), "unicast not multicast");
	IP4_ADDR(&a, 224, 0, 0, 1);
	TEST_ASSERT(ip4_addr_ismulticast(&a), "224.0.0.1 multicast");
	IP4_ADDR(&a, 169, 254, 1, 1);
	TEST_ASSERT(ip4_addr_islinklocal(&a), "169.254/16 link-local");
	IP4_ADDR(&a, 127, 1, 2, 3);
	TEST_ASSERT(ip4_addr_isloopback(&a), "127/8 loopback");
	IP4_ADDR(&a, 128, 0, 0, 1);
	TEST_ASSERT(!ip4_addr_isloopback(&a), "128.0.0.1 not loopback");
}

static void test_ip4_addr_network(void)
{
	ip4_addr_t a1, a2, mask;

	IP4_ADDR(&a1, 192, 168, 1, 1);
	IP4_ADDR(&a2, 192, 168, 1, 200);
	IP4_ADDR(&mask, 255, 255, 255, 0);
	TEST_ASSERT(ip4_addr_net_eq(&a1, &a2, &mask), "same /24");
	IP4_ADDR(&a2, 192, 168, 2, 1);
	TEST_ASSERT(!ip4_addr_net_eq(&a1, &a2, &mask), "different /24");
	TEST_ASSERT(ip4_addr_eq(&a1, &a1), "equal");
	TEST_ASSERT(!ip4_addr_eq(&a1, &a2), "not equal");
}

static void test_ip4_addr_text(void)
{
	ip4_addr_t a;
	char buf[16];

	TEST_ASSERT(ip4addr_aton("10.123.0.1", &a), "aton");
	TEST_ASSERT_EQ(ip4_addr1(&a), 10, "octet 1");
	TEST_ASSERT_EQ(ip4_addr4(&a), 1, "octet 4");
	TEST_ASSERT(strcmp(ip4addr_ntoa_r(&a, buf, sizeof(buf)), "10.123.0.1") == 0, "ntoa");
	TEST_ASSERT(!ip4addr_aton("10.123.0.256", &a), "aton rejects >255");
	TEST_ASSERT(!ip4addr_aton("not an address", &a), "aton rejects junk");
}

void test_ip4_addr(void)
{
	RUN_TEST(test_ip4_addr_classify);
	RUN_TEST(test_ip4_addr_network);
	RUN_TEST(test_ip4_addr_text);
}
