/* SPDX-License-Identifier: BSD-3-Clause
 * One stack instance per lcore: two instances run concurrently, each with
 * its own netif, listening on the same port, exchanging data with its own
 * simulated peer.  Shared state would corrupt lists, fail the second bind
 * with ERR_USE, or trip ASan.
 */
#include "test.h"
#include "harness.h"

#include "dpip/raw.h"
#include "dpip/udp.h"

#include <rte_launch.h>
#include <rte_lcore.h>

#define ROUNDS 200
#define PORT   8080

struct instance_result {
	int ok;
	char reason[96];
	unsigned netifs;	/* on this instance's netif_list at the end */
	unsigned pcbs;		/* active pcbs seen while running */
	u32_t bytes;
	unsigned cbs_after_fini;	/* worker: control blocks left by dpip_fini() */
	unsigned err_calls;		/* worker: its client's err callback */
	int reinit;			/* worker: dpip_init() after dpip_fini() */
	int forwarding;			/* worker: in that second instance */
	int icmp_errors;		/* worker: allowed there, of two */
	const char *cc;			/* worker: its default congestion control */
	struct dpip_timer retry;	/* worker: armed by that callback */
};

/* Set up a stack on the calling lcore, run ROUNDS echo-like exchanges,
   tear it all down.  Used by both lcores. */
static void run_instance(struct instance_result *r, const char *ip,
			 const char *peer, int fresh_stack)
{
	struct test_netif tn;
	struct test_conn c;
	char data[500];
	int i;

	memset(r, 0, sizeof(*r));
	if (fresh_stack) {
		if (harness_stack_init() != 0) {
			snprintf(r->reason, sizeof(r->reason), "dpip_init failed");
			return;
		}
	}
	memset(data, 'm', sizeof(data));
	test_netif_add(&tn, ip, "255.255.255.0");
	tn.capture = 1;
	test_conn_init(&c, &tn, peer, 40000, PORT);

	for (i = 0; i < ROUNDS; i++) {
		struct tcp_pcb *lpcb = test_conn_open_passive(&c);
		struct netif *n;
		unsigned pcbs = 0;
		struct tcp_pcb *p;

		if (lpcb == NULL) {
			snprintf(r->reason, sizeof(r->reason), "round %d: open failed", i);
			goto out;
		}
		test_netif_drop_tx(&tn);
		test_conn_send(&c, TCP_ACK | TCP_PSH, data, sizeof(data));
		tcp_write(c.app.pcb, data, sizeof(data), TCP_WRITE_FLAG_COPY);
		tcp_output(c.app.pcb);
		test_conn_drain_tx(&c, NULL);
		test_conn_send(&c, TCP_ACK, NULL, 0);
		if (c.app.recv_bytes != sizeof(data) || c.app.sent_bytes != sizeof(data)) {
			snprintf(r->reason, sizeof(r->reason), "round %d: recv %u sent %u",
				 i, c.app.recv_bytes, c.app.sent_bytes);
			goto out;
		}
		r->bytes += c.app.recv_bytes;
		TAILQ_FOREACH(p, &tcp_active_pcbs, next)
			pcbs++;
		if (pcbs > r->pcbs)
			r->pcbs = pcbs;
		for (n = netif_list; n != NULL; n = n->next)
			r->netifs++;
		if (c.app.pcb->local_ip.u_addr.ip4.addr != ip_2_ip4(&tn.ip)->addr) {
			snprintf(r->reason, sizeof(r->reason), "round %d: pcb bound to another instance's address", i);
			goto out;
		}
	}
	r->netifs = 0;
	{
		struct netif *n;
		for (n = netif_list; n != NULL; n = n->next)
			r->netifs++;
	}
	r->ok = 1;
out:
	test_conn_reset(&c);
	test_netif_remove(&tn);
}

static void retry_fired(void *arg)
{
	(void)arg;
}

static void client_err(void *arg, err_t err);

static void client_connect(struct instance_result *r)
{
	struct tcp_pcb *pcb = tcp_new();
	ip_addr_t peer;

	if (pcb == NULL)
		return;
	test_ipaddr(&peer, "192.168.9.2");
	tcp_arg(pcb, r);
	tcp_err(pcb, client_err);
	if (tcp_connect(pcb, &peer, 80, NULL) != ERR_OK)
		tcp_close(pcb);
}

/* client logic: on an error, reconnect at once and arm a retry timer */
static void client_err(void *arg, err_t err)
{
	struct instance_result *r = arg;

	(void)err;
	dpip_timer_arm_us(&r->retry, 1000000);
	if (++r->err_calls < 10)	/* bounded: a regression fails instead of hanging */
		client_connect(r);
}

static int worker(void *arg)
{
	struct instance_result *r = arg;
	struct udp_pcb *udp, *kept;
	struct test_netif tn;

	run_instance(r, "192.168.9.1", "192.168.9.2", 1);
	/* something for dpip_fini() to free besides what the run left */
	udp = udp_new();
	udp_bind(udp, IP_ANY_TYPE, 7);
	raw_new(253);	/* never bound, but RAW pcbs are listed from raw_new() */
	/* and one never bound, which stays the application's to free */
	kept = udp_new();
	/* and a client whose err callback dpip_fini() runs */
	test_netif_add(&tn, "192.168.9.1", "255.255.255.0");
	dpip_timer_init(&r->retry, retry_fired, NULL);
	client_connect(r);
	/* settings are the instance's: the next one starts from the defaults */
	ip_set_forwarding(1);
	ip_icmp_error_rate_set(1);
	tcp_set_default_congestion_control("reno");
	dpip_fini();
	r->reinit = harness_stack_init();
	r->forwarding = ip_forwarding();
	r->icmp_errors = ip_icmp_error_allowed() + ip_icmp_error_allowed();
	r->cc = tcp_get_default_congestion_control();
	udp_remove(kept);
	dpip_fini();
	r->cbs_after_fini = dpip_control_blocks_in_use() + unit_alloc_outstanding;
	return 0;
}

static void test_two_instances_concurrently(void)
{
	struct instance_result mine, theirs;
	unsigned lcore = rte_get_next_lcore(-1, 1, 0);

	if (lcore >= RTE_MAX_LCORE) {
		printf("  SKIP %s: no worker lcore (run with -l 0,1)\n", __func__);
		return;
	}
	TEST_ASSERT_EQ(rte_eal_remote_launch(worker, &theirs, lcore), 0, "launch worker");
	run_instance(&mine, "192.168.8.1", "192.168.8.2", 0);
	rte_eal_wait_lcore(lcore);

	TEST_ASSERT(theirs.ok, theirs.reason);
	TEST_ASSERT(mine.ok, mine.reason);
	TEST_ASSERT_EQ(theirs.bytes, ROUNDS * 500, "worker exchanged all data");
	TEST_ASSERT_EQ(mine.bytes, ROUNDS * 500, "main exchanged all data");
	TEST_ASSERT_EQ(theirs.pcbs, 1, "worker saw only its own connection");
	TEST_ASSERT_EQ(mine.pcbs, 1, "main saw only its own connection");
	TEST_ASSERT_EQ(theirs.netifs, 1, "worker saw only its own netif");
	TEST_ASSERT_EQ(mine.netifs, 1, "main saw only its own netif");
	TEST_ASSERT(netif_list == NULL, "main instance clean afterwards");
	TEST_ASSERT_EQ(theirs.reinit, 0, "dpip_init again after dpip_fini");
	TEST_ASSERT(!theirs.forwarding, "a new instance does not forward");
	TEST_ASSERT_EQ(theirs.icmp_errors, 2, "and has the default ICMP error rate");
	TEST_ASSERT(strcmp(theirs.cc, "cubic") == 0, "and congestion control");
	TEST_ASSERT_EQ(theirs.cbs_after_fini, 0, "dpip_fini freed the worker's control blocks");
	TEST_ASSERT_EQ(theirs.err_calls, 1, "the reconnect from the err callback was refused");
	TEST_ASSERT(!dpip_timer_pending(&theirs.retry), "dpip_fini cancelled the application's timer");
}

static void test_init_on_live_lcore(void)
{
	TEST_ASSERT_EQ(harness_stack_init(), -EBUSY, "second dpip_init on a live lcore refused");
}

void test_multicore(void)
{
	RUN_TEST(test_two_instances_concurrently);
	RUN_TEST(test_init_on_live_lcore);
}
