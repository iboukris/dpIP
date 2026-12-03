/* SPDX-License-Identifier: BSD-3-Clause */
#include "test.h"
#include "harness.h"

int tests_run;
int tests_failed;

int main(int argc, char **argv)
{
	unsigned baseline;

	if (harness_init(argc, argv) != 0)
		return EXIT_FAILURE;
	baseline = harness_mbufs_in_use();

	printf("=== unit tests ===\n");
	test_timers();
	test_pbuf();
	test_ip4_addr();
	test_etharp();
	test_ethdev();
	test_udp();
	test_raw();
	test_icmp();
	test_ip_frag();
	test_forward();
	test_vlan();
	test_tcp();
	test_multicore();

	/* every suite must give back what it took */
	tests_run++;
	if (harness_mbufs_in_use() != baseline) {
		fprintf(stderr, "FAIL: mbuf leak: %u in use, baseline %u\n",
			harness_mbufs_in_use(), baseline);
		tests_failed++;
	}
	if (unit_alloc_outstanding != 0) {
		fprintf(stderr, "FAIL: %zu control blocks still allocated\n",
			unit_alloc_outstanding);
		tests_failed++;
	}

	printf("--- %d/%d tests passed ---\n", tests_run - tests_failed, tests_run);
	fprintf(stderr, "--- %d/%d tests passed ---\n", tests_run - tests_failed, tests_run);
	rte_eal_cleanup();
	return tests_failed ? EXIT_FAILURE : EXIT_SUCCESS;
}
