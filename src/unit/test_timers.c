/* SPDX-License-Identifier: BSD-3-Clause */

/* The instance's timers (timeouts.c): a one-shot heap run from
   sys_check_timeouts(). */

#include "test.h"
#include "harness.h"

#include "dpip/sys.h"
#include "dpip/timeouts.h"

static int fired;
static struct dpip_timer timer_a, timer_b, timer_c;

static void fire_b(void *arg)
{
	(void)arg;
	fired |= 2;
}

static void fire_c(void *arg)
{
	(void)arg;
	fired |= 4;
}

/* stops b, moves c out of this pass, re-arms itself */
static void fire_a(void *arg)
{
	(void)arg;
	fired |= 1;
	dpip_timer_stop(&timer_b);
	dpip_timer_arm_us(&timer_c, 1000 * 1000);
	dpip_timer_arm_us(&timer_a, 1000 * 1000);
}

static void spin_us(uint64_t us)
{
	uint64_t end = sys_now_us() + us;

	while (sys_now_us() < end)
		;
}

/* A timer callback that stops another timer due in the same pass -- the
   TCP tick freeing a connection whose pacing timer is due -- keeps it from
   running: the stop takes effect at once, not after the pass.  Re-arming
   one, itself included, moves it. */
static void test_timer_stop_in_callback(void)
{
	fired = 0;
	dpip_timer_init(&timer_a, fire_a, NULL);
	dpip_timer_init(&timer_b, fire_b, NULL);
	dpip_timer_init(&timer_c, fire_c, NULL);
	TEST_ASSERT_EQ(dpip_timer_arm_us(&timer_a, 1), 0, "armed");
	TEST_ASSERT_EQ(dpip_timer_arm_us(&timer_b, 2), 0, "armed");
	TEST_ASSERT_EQ(dpip_timer_arm_us(&timer_c, 3), 0, "armed");
	TEST_ASSERT(dpip_timer_pending(&timer_b), "pending");
	spin_us(1000);
	sys_check_timeouts();
	TEST_ASSERT_EQ(fired, 1, "the stopped and the moved timer did not run");
	TEST_ASSERT(!dpip_timer_pending(&timer_b), "the stopped one is not pending");
	TEST_ASSERT(dpip_timer_pending(&timer_c), "the moved one is");
	TEST_ASSERT(dpip_timer_pending(&timer_a), "re-armed from its callback");
	dpip_timer_stop(&timer_a);
	dpip_timer_stop(&timer_c);
	TEST_ASSERT(!dpip_timer_pending(&timer_a) && !dpip_timer_pending(&timer_c), "stopped");
}

enum { NORDER = 40 };
static struct dpip_timer ordered[NORDER];
static uint64_t expiry[NORDER], fired_expiry[NORDER];
static int norder;

static void fire_ordered(void *arg)
{
	if (norder < NORDER)
		fired_expiry[norder] = expiry[(struct dpip_timer *)arg - ordered];
	norder++;
}

/* Timers fire in order of expiry whatever the order they were armed in,
   each once, with a heap deep enough to be reordered on the way.  The
   order is judged by the expiry each timer got, not by the delays asked
   for: those count from each call, and a preempted test would arm them
   out of step. */
static void test_timer_order(void)
{
	int i;

	norder = 0;
	for (i = 0; i < NORDER; i++) {
		int k = (i * 17) % NORDER;	/* 17 is coprime with 40: a permutation */

		dpip_timer_init(&ordered[k], fire_ordered, &ordered[k]);
		TEST_ASSERT_EQ(dpip_timer_arm_us(&ordered[k], 100 + 10 * k), 0, "armed");
	}
	/* a few are moved after arming: still in order of their new expiry */
	TEST_ASSERT_EQ(dpip_timer_arm_us(&ordered[NORDER - 1], 100 + 10 * (NORDER - 1)), 0, "moved");
	TEST_ASSERT_EQ(dpip_timer_arm_us(&ordered[0], 100), 0, "moved");
	for (i = 0; i < NORDER; i++)
		expiry[i] = ordered[i].expire;
	spin_us(100 + 10 * NORDER + 100);
	/* one pass, unless the arming was stretched */
	for (i = 0; i < 1000 && norder < NORDER; i++) {
		sys_check_timeouts();
		if (norder < NORDER)
			spin_us(100);
	}
	TEST_ASSERT_EQ(norder, NORDER, "each fired once");
	for (i = 0; i < NORDER; i++) {
		TEST_ASSERT(i == 0 || fired_expiry[i - 1] <= fired_expiry[i], "in order of expiry");
		TEST_ASSERT(!dpip_timer_pending(&ordered[i]), "not pending afterwards");
	}
}

void test_timers(void)
{
	RUN_TEST(test_timer_stop_in_callback);
	RUN_TEST(test_timer_order);
}
