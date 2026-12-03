/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef DPIP_UNIT_TEST_H
#define DPIP_UNIT_TEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int tests_run;
extern int tests_failed;

#define TEST_FAIL(msg) do { \
	fprintf(stderr, "FAIL: %s (%s:%d) -- %s\n", __func__, __FILE__, __LINE__, msg); \
	tests_failed++; \
	return; \
} while (0)

#define TEST_ASSERT(cond, msg) do { if (!(cond)) TEST_FAIL(msg); } while (0)

#define TEST_ASSERT_EQ(a, b, msg) do { \
	long long _a = (long long)(a), _b = (long long)(b); \
	if (_a != _b) { \
		fprintf(stderr, "FAIL: %s (%s:%d) -- %s (expected %lld, got %lld)\n", \
			__func__, __FILE__, __LINE__, msg, _b, _a); \
		tests_failed++; \
		return; \
	} \
} while (0)

/* The RUN line goes to stderr with the stack's log, which then says what
   test each of its lines belongs to. */
#define RUN_TEST(fn) do { \
	int _failed = tests_failed; \
	tests_run++; \
	fprintf(stderr, "  RUN  %s\n", #fn); \
	fn(); \
	if (tests_failed != _failed) printf("  FAIL %s\n", #fn); \
} while (0)

/* Suites, one per file. */
void test_pbuf(void);
void test_ip4_addr(void);
void test_etharp(void);
void test_ethdev(void);
void test_udp(void);
void test_raw(void);
void test_icmp(void);
void test_tcp(void);
void test_multicore(void);
void test_ip_frag(void);
void test_forward(void);
void test_vlan(void);
void test_timers(void);

#endif /* DPIP_UNIT_TEST_H */
