/* SPDX-License-Identifier: BSD-3-Clause
 * TCP: a simulated peer (harness.h) drives the state machine through the
 * real input path and inspects what the stack transmits.
 */
#include "test.h"
#include "harness.h"
#include "dpip/sys.h"
#include "dpip/tcp_cc.h"

#define LOCAL_PORT 8080
#define PEER_PORT  40000

static struct test_netif tn;
static struct test_conn c;
#define app (c.app)

static err_t app_connected(void *arg, struct tcp_pcb *pcb, err_t err)
{
	struct test_app *a = arg;

	(void)pcb;
	a->connected++;
	return err;
}

/* ---- basics ---------------------------------------------------------- */

static void test_tcp_pcb_api(void)
{
	struct tcp_pcb *pcb, *other;

	test_conn_reset(&c);
	pcb = tcp_new();
	other = tcp_new();
	TEST_ASSERT(pcb != NULL && other != NULL, "tcp_new");
	TEST_ASSERT_EQ(pcb->state, CLOSED, "new pcb is CLOSED");
	TEST_ASSERT_EQ(tcp_listen(pcb), ERR_VAL, "listen unbound refused");
	TEST_ASSERT_EQ(pcb->state, CLOSED, "still CLOSED");
	TEST_ASSERT_EQ(tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT), ERR_OK, "bind");
	TEST_ASSERT_EQ(tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT + 1), ERR_VAL, "rebind refused");
	TEST_ASSERT_EQ(tcp_bind(other, IP_ANY_TYPE, LOCAL_PORT), ERR_USE, "port in use");
	TEST_ASSERT_EQ(tcp_listen(pcb), ERR_OK, "listen");
	TEST_ASSERT_EQ(pcb->state, LISTEN, "LISTEN");
	TEST_ASSERT_EQ(tcp_close(pcb), ERR_OK, "close listener");
	tcp_abort(other);
}

/* Connection calls on a listener do nothing, tcp_abort closes it;
   before ESTABLISHED tcp_recved has no window to announce. */
static void test_tcp_listener_misuse(void)
{
	struct tcp_pcb *pcb;
	unsigned cbs;
	u32_t tx;

	test_conn_reset(&c);
	cbs = dpip_control_blocks_in_use();
	tx = tn.tx_calls;
	pcb = tcp_new();
	tcp_recved(pcb, 4096);
	tcp_close(pcb);
	TEST_ASSERT_EQ(tn.tx_calls, tx, "no ACK from a CLOSED pcb");
	pcb = tcp_new();
	tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT);
	TEST_ASSERT_EQ(tcp_listen(pcb), ERR_OK, "listen");
	tcp_recv(pcb, NULL);
	tcp_sent(pcb, NULL);
	tcp_err(pcb, NULL);
	tcp_poll(pcb, NULL, 1);
	tcp_recved(pcb, 4096);
	TEST_ASSERT_EQ(tcp_output(pcb), ERR_OK, "output: nothing to send");
	tcp_abort(pcb);
	TEST_ASSERT_EQ(tn.tx_calls, tx, "nothing sent");
	TEST_ASSERT_EQ(dpip_control_blocks_in_use(), cbs, "listener freed");
	pcb = tcp_new();
	TEST_ASSERT_EQ(tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT), ERR_OK, "port free again");
	tcp_close(pcb);
}

static void test_tcp_alloc_failure(void)
{
	struct tcp_pcb *pcbs[4];
	int i;

	test_conn_reset(&c);
	unit_alloc_limit = unit_alloc_outstanding + 4;
	for (i = 0; i < 4; i++) {
		pcbs[i] = tcp_new();
		TEST_ASSERT(pcbs[i] != NULL, "tcp_new within limit");
	}
	TEST_ASSERT(tcp_new() == NULL, "tcp_new fails at limit");
	unit_alloc_limit = 0;
	for (i = 0; i < 4; i++)
		tcp_abort(pcbs[i]);
	pcbs[0] = tcp_new();
	TEST_ASSERT(pcbs[0] != NULL, "tcp_new after recovery");
	tcp_abort(pcbs[0]);
}

struct abort_other {
	struct tcp_pcb *other;
	int err_calls;
	err_t last_err;
};

static void abort_other_err(void *arg, err_t err)
{
	struct abort_other *a = arg;

	a->err_calls++;
	a->last_err = err;
	tcp_abort(a->other);
}

/* The address going away aborts its pcbs; an err callback may abort the
   next one (dpip_app's proxy aborts the other leg). */
static void test_tcp_addr_change_aborts(void)
{
	struct abort_other ao = { 0 };
	struct tcp_pcb *pcb;
	ip_addr_t other;
	unsigned pcbs;

	test_conn_reset(&c);
	pcbs = dpip_control_blocks_in_use();
	pcb = tcp_new();
	ao.other = tcp_new();
	TEST_ASSERT(pcb != NULL && ao.other != NULL, "tcp_new");
	TEST_ASSERT_EQ(tcp_bind(pcb, &tn.ip, LOCAL_PORT), ERR_OK, "bind");
	TEST_ASSERT_EQ(tcp_bind(ao.other, &tn.ip, LOCAL_PORT + 1), ERR_OK, "bind");
	tcp_arg(pcb, &ao);
	tcp_err(pcb, abort_other_err);
	test_app_attach(&app, ao.other);

	test_ipaddr(&other, "192.168.3.9");
	netif_set_addr(&tn.netif, ip_2_ip4(&other), netif_ip4_netmask(&tn.netif),
		       netif_ip4_gw(&tn.netif));
	netif_set_addr(&tn.netif, ip_2_ip4(&tn.ip), netif_ip4_netmask(&tn.netif),
		       netif_ip4_gw(&tn.netif));
	TEST_ASSERT_EQ(ao.err_calls, 1, "first aborted once");
	TEST_ASSERT_EQ(ao.last_err, ERR_ABRT, "first ERR_ABRT");
	TEST_ASSERT_EQ(app.err_calls, 1, "second aborted once");
	TEST_ASSERT_EQ(app.last_err, ERR_ABRT, "second ERR_ABRT");
	TEST_ASSERT_EQ(dpip_control_blocks_in_use(), pcbs, "both freed");
}

/* The walk goes on past a pcb on another address after an abort. */
static void test_tcp_addr_change_skips_others(void)
{
	struct tcp_pcb *a1, *b, *a2;
	ip_addr_t other;
	unsigned pcbs;

	test_conn_reset(&c);
	pcbs = dpip_control_blocks_in_use();
	a1 = tcp_new();
	b = tcp_new();
	a2 = tcp_new();
	TEST_ASSERT(a1 != NULL && b != NULL && a2 != NULL, "tcp_new");
	TEST_ASSERT_EQ(tcp_bind(a1, &tn.ip, LOCAL_PORT), ERR_OK, "bind");
	TEST_ASSERT_EQ(tcp_bind(b, IP_ANY_TYPE, LOCAL_PORT + 1), ERR_OK, "bind");
	TEST_ASSERT_EQ(tcp_bind(a2, &tn.ip, LOCAL_PORT + 2), ERR_OK, "bind");
	test_app_attach(&app, a1);
	test_app_attach(&app, a2);

	test_ipaddr(&other, "192.168.3.9");
	netif_set_addr(&tn.netif, ip_2_ip4(&other), netif_ip4_netmask(&tn.netif),
		       netif_ip4_gw(&tn.netif));
	netif_set_addr(&tn.netif, ip_2_ip4(&tn.ip), netif_ip4_netmask(&tn.netif),
		       netif_ip4_gw(&tn.netif));
	TEST_ASSERT_EQ(app.err_calls, 2, "both aborted");
	TEST_ASSERT_EQ(app.last_err, ERR_ABRT, "ERR_ABRT");
	TEST_ASSERT_EQ(dpip_control_blocks_in_use(), pcbs + 1, "the wildcard one kept");
	tcp_close(b);
	TEST_ASSERT_EQ(dpip_control_blocks_in_use(), pcbs, "freed");
}

/* ---- connection setup ------------------------------------------------ */

static void test_tcp_passive_open(void)
{
	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "SYN-ACK sent");
	TEST_ASSERT_EQ(app.accepted, 1, "accept callback");
	TEST_ASSERT(app.pcb != NULL && app.pcb->state == ESTABLISHED, "ESTABLISHED");
	TEST_ASSERT_EQ(app.pcb->remote_port, PEER_PORT, "remote port");
	test_tcp_remove_all();
}

static void test_tcp_syn_to_closed_port_gets_rst(void)
{
	struct test_tcp_info info;

	test_conn_reset(&c);
	c.seq = 5000;
	c.ack = 0;
	test_conn_send(&c, TCP_SYN, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "reply sent");
	/* RFC 9293 3.10.7.1: the SYN had no ACK, so <SEQ=0><ACK=SEG.SEQ+1><RST,ACK> */
	TEST_ASSERT_EQ(info.flags, TCP_RST | TCP_ACK, "RST,ACK for closed port");
	TEST_ASSERT_EQ(info.seq, 0, "sequence zero");
	TEST_ASSERT_EQ(info.ack, 5001, "RST acks the SYN");

	/* a stray ACK: <SEQ=SEG.ACK><RST>, no ACK */
	test_conn_send_raw(&c, 7000, 424242, TCP_ACK, c.wnd, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "reply sent");
	TEST_ASSERT_EQ(info.flags, TCP_RST, "bare RST for a stray ACK");
	TEST_ASSERT_EQ(info.seq, 424242, "sequence taken from the ACK");
}

/* p as a three-segment chain split at off1 and off2, as a reassembled
   datagram can be */
static struct rte_mbuf *split_chain(struct rte_mbuf *p, u16_t off1, u16_t off2)
{
	u16_t len = (u16_t)rte_pktmbuf_pkt_len(p);
	struct rte_mbuf *a = pbuf_alloc(off1);
	struct rte_mbuf *b = pbuf_alloc(off2 - off1);
	struct rte_mbuf *c3 = pbuf_alloc(len - off2);

	pbuf_copy_partial(p, rte_pktmbuf_mtod(a, void *), off1, 0);
	pbuf_copy_partial(p, rte_pktmbuf_mtod(b, void *), off2 - off1, off1);
	pbuf_copy_partial(p, rte_pktmbuf_mtod(c3, void *), len - off2, off2);
	rte_pktmbuf_free(p);
	rte_pktmbuf_chain(b, c3);
	rte_pktmbuf_chain(a, b);
	return a;
}

/* A SYN from the peer: optlen bytes of options, then the rest of the len
   bytes of opts as data, in three mbufs split off1 and off2 bytes into
   the options */
static void send_split_syn(const u8_t *opts, u16_t len, u16_t optlen,
			   u16_t off1, u16_t off2)
{
	u16_t hlen = IP_IS_V6(&c.peer_ip) ? IP6_HLEN : IP_HLEN;
	struct tcp_hdr *th;
	struct rte_mbuf *p;

	p = test_tcp_segment(&c.peer_ip, c.peer_port, c.local_ip, c.local_port,
			     c.seq, 0, TCP_SYN, 8192, opts, len);
	th = rte_pktmbuf_mtod_offset(p, struct tcp_hdr *, hlen);
	TCPH_HDRLEN_FLAGS_SET(th, (TCP_HLEN + optlen) / 4, TCP_SYN);
	th->cksum = 0;
	th->cksum = test_transport_cksum(p, IP_PROTO_TCP, TCP_HLEN + len,
					 &c.peer_ip, c.local_ip);
	test_ip_input(&tn, split_chain(p, hlen + TCP_HLEN + off1, hlen + TCP_HLEN + off2));
}

/* TCP options that straddle two or three mbufs of a chain are read across
   them and applied (this used to trip an assertion meant for lwIP's pbuf
   lengths). */
static void test_tcp_options_across_segments(void)
{
	/* options, then data (a SYN may carry some) */
	static const u8_t opts[12 + 10] = { 2, 4, 0x05, 0xb4,	/* MSS 1460 */
					    1, 1, 4, 2,		/* NOP NOP SACK_PERM */
					    1, 1, 1, 0,		/* NOP NOP NOP EOL */
					    'd', 'a', 't', 'a' };
	static const u16_t off2[] = { 12, 8 };
	struct test_tcp_info info;
	struct tcp_pcb *pcb;
	unsigned i;

	test_conn_reset(&c);
	c.seq = 5000;
	for (i = 0; i < RTE_DIM(off2); i++) {
		send_split_syn(opts, sizeof(opts), 12, 4, off2[i]);
		TEST_ASSERT(test_conn_pop_tx(&c, &info), "reply sent");
		TEST_ASSERT_EQ(info.flags, TCP_RST | TCP_ACK, "closed port: RST");
		TEST_ASSERT_EQ(info.ack, 5000 + 1 + 10, "for the SYN and its data");

		pcb = tcp_new();
		tcp_bind(pcb, IP_ANY_TYPE, c.local_port);
		tcp_listen(pcb);
		send_split_syn(opts, sizeof(opts), 12, 4, off2[i]);
		TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK");
		pcb = TAILQ_FIRST(&tcp_active_pcbs);
		TEST_ASSERT(pcb->flags & TF_SACK, "SACK permitted applied");
		TEST_ASSERT(pcb->mss != tcp_initial_mss(&c.peer_ip), "MSS applied");
		test_conn_reset(&c);
	}
}

/* A kind in the options' last byte has no length byte: the options end
   there.  Split, they are read from a copy just their size. */
static void test_tcp_option_kind_at_end(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *lpcb;
	u8_t opts[40];

	memset(opts, DPIP_TCP_OPT_NOP, sizeof(opts));
	opts[39] = DPIP_TCP_OPT_MSS;
	test_conn_reset(&c);
	lpcb = tcp_new();
	tcp_bind(lpcb, IP_ANY_TYPE, c.local_port);
	tcp_listen(lpcb);
	tcp_arg(lpcb, &app);
	tcp_accept(lpcb, test_app_accept);
	c.seq = 1000;
	c.ack = 0;
	send_split_syn(opts, sizeof(opts), sizeof(opts), 16, 36);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK");
	c.seq++;
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(app.pcb != NULL, "accepted");
	TEST_ASSERT_EQ(app.pcb->mss, tcp_initial_mss(&c.peer_ip), "default MSS");
	test_tcp_remove_all();
}

/* A segment from the peer carrying options (a multiple of 4 bytes) */
static void send_with_options(u8_t flags, const u8_t *opts, u16_t optlen)
{
	u16_t hlen = IP_IS_V6(&c.peer_ip) ? IP6_HLEN : IP_HLEN;
	struct rte_mbuf *p;
	struct tcp_hdr *th;

	p = test_tcp_segment(&c.peer_ip, c.peer_port, c.local_ip, c.local_port,
			     c.seq, c.ack, flags, c.wnd, opts, optlen);
	th = rte_pktmbuf_mtod_offset(p, struct tcp_hdr *, hlen);
	TCPH_HDRLEN_FLAGS_SET(th, (TCP_HLEN + optlen) / 4, flags);
	th->cksum = 0;
	th->cksum = test_transport_cksum(p, IP_PROTO_TCP, TCP_HLEN + optlen,
					 &c.peer_ip, c.local_ip);
	test_ip_input(&tn, p);
}

/* A peer's MSS below what an option-carrying segment needs is raised to
   TCP_MIN_MSS (with timestamps, MSS 8 made tcp_write() copy 64 KB into an
   11-byte mbuf), and only a SYN's MSS option counts. */
static void test_tcp_tiny_mss(void)
{
	static const u8_t opts[] = { 2, 4, 0, 8,		/* MSS 8 */
				     1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0 };	/* TS */
	static const u8_t mss_opt[] = { 2, 4, 0x05, 0xb4 };	/* MSS 1460 */
	struct tcp_pcb *lpcb;
	struct test_tcp_info info;
	char buf[200];	/* within the initial window of 4 segments */
	u32_t bytes = 0;

	test_conn_reset(&c);
	lpcb = tcp_new();
	tcp_bind(lpcb, IP_ANY_TYPE, c.local_port);
	tcp_listen(lpcb);
	tcp_arg(lpcb, &app);
	tcp_accept(lpcb, test_app_accept);
	c.seq = 1000;
	c.ack = 0;
	send_with_options(TCP_SYN, opts, sizeof(opts));
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK");
	c.seq++;
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(app.pcb != NULL, "accepted");
	TEST_ASSERT_EQ(app.pcb->mss, TCP_MIN_MSS, "MSS raised to the floor");

	send_with_options(TCP_ACK, mss_opt, sizeof(mss_opt));
	TEST_ASSERT_EQ(app.pcb->mss, TCP_MIN_MSS, "an MSS option off a SYN ignored");
	tcp_nagle_disable(app.pcb);
	memset(buf, 'm', sizeof(buf));
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	while (test_conn_pop_tx(&c, &info)) {
		TEST_ASSERT(info.len <= TCP_MIN_MSS, "segments within the MSS");
		bytes += info.len;
	}
	TEST_ASSERT_EQ(bytes, sizeof(buf), "everything sent");
	test_tcp_remove_all();
}

/* The route's MTU caps every SYN's MSS: a SYN resent to SYN-RECEIVED and
   the peer's SYN in a simultaneous open too. */
static void test_tcp_syn_mss_route(void)
{
	static const u8_t mss_opt[] = { 2, 4, 0x05, 0xb4 };	/* MSS 1460 */
	u16_t mtu = tn.netif.mtu, mtu6 = tn.netif.mtu6;
	u16_t mss = 1000 - (IP_IS_V6(&c.peer_ip) ? IP6_HLEN : IP_HLEN) - TCP_HLEN;
	struct test_tcp_info info;
	struct tcp_pcb *pcb;

	test_conn_reset(&c);
	tn.netif.mtu = tn.netif.mtu6 = 1000;
	pcb = tcp_new();
	tcp_bind(pcb, IP_ANY_TYPE, c.local_port);
	tcp_listen(pcb);
	tcp_arg(pcb, &app);
	tcp_accept(pcb, test_app_accept);
	c.seq = 1000;
	c.ack = 0;
	send_with_options(TCP_SYN, mss_opt, sizeof(mss_opt));
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK");
	send_with_options(TCP_SYN, mss_opt, sizeof(mss_opt));
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK resent");
	c.seq++;
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(app.pcb != NULL, "accepted");
	TEST_ASSERT_EQ(app.pcb->mss, mss, "resent SYN: MSS within the MTU");

	test_conn_reset(&c);
	pcb = tcp_new_ip_type(IP_GET_TYPE(&c.peer_ip));
	test_app_attach(&app, pcb);
	tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT);
	TEST_ASSERT_EQ(tcp_connect(pcb, &c.peer_ip, PEER_PORT, NULL), ERR_OK, "connect");
	c.seq = 5000;
	c.ack = 0;
	send_with_options(TCP_SYN, mss_opt, sizeof(mss_opt));
	TEST_ASSERT_EQ(pcb->state, SYN_RCVD, "SYN-RECEIVED");
	TEST_ASSERT_EQ(pcb->mss, mss, "simultaneous open: MSS within the MTU");
	test_conn_reset(&c);
	tn.netif.mtu = mtu;
	tn.netif.mtu6 = mtu6;
}

/* The SYN that made the connection negotiated its options, and our
   SYN|ACK answered them.  Another SYN in SYN-RECEIVED -- resent, or with
   any sequence number -- changes nothing: it turned on scaling, SACK and
   timestamps the peer never heard us agree to, and set the MSS. */
static void test_tcp_syn_rcvd_keeps_options(void)
{
	static const u8_t opts[] = { 2, 4, 0, 100,		/* MSS 100 */
				     1, 3, 3, 7,		/* NOP WS 7 */
				     1, 1, 4, 2,		/* NOP NOP SACK_PERM */
				     1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0 };	/* TS */
	static const u32_t seqs[] = { 2000, 1000 };
	struct test_tcp_info info;
	struct tcp_pcb *lpcb, *pcb;
	unsigned i;
	u16_t mss;

	test_conn_reset(&c);
	lpcb = tcp_new();
	tcp_bind(lpcb, IP_ANY_TYPE, c.local_port);
	tcp_listen(lpcb);
	tcp_arg(lpcb, &app);
	tcp_accept(lpcb, test_app_accept);
	c.seq = 1000;
	c.ack = 0;
	test_conn_send_raw(&c, c.seq, 0, TCP_SYN, c.wnd, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK");
	pcb = TAILQ_FIRST(&tcp_active_pcbs);
	mss = pcb->mss;
	for (i = 0; i < RTE_DIM(seqs); i++) {
		c.seq = seqs[i];
		send_with_options(TCP_SYN, opts, sizeof(opts));
		TEST_ASSERT_EQ(pcb->flags & (TF_WND_SCALE | TF_SACK | TF_TIMESTAMP), 0,
			       "nothing negotiated by a later SYN");
		TEST_ASSERT_EQ(pcb->mss, mss, "nor its MSS taken");
	}
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK),
		    "the resent SYN answered");
	c.seq = 1001;
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(app.pcb == pcb && pcb->state == ESTABLISHED, "accepted");
	TEST_ASSERT_EQ(pcb->rcv_wnd, TCPWND_MIN16(TCP_WND), "the window not scaled");
	test_tcp_remove_all();
}

/* An option of a captured segment, NULL if none. */
static const u8_t *captured_opt(const struct rte_mbuf *m, u8_t kind)
{
	u16_t hlen = (rte_pktmbuf_mtod(m, const u8_t *)[0] >> 4) == 6 ? IP6_HLEN : IP_HLEN;
	const struct tcp_hdr *th = rte_pktmbuf_mtod_offset(m, const struct tcp_hdr *, hlen);
	const u8_t *o = (const u8_t *)(th + 1), *end = (const u8_t *)th + TCPH_HDRLEN_BYTES(th);

	while (o < end && *o != 0) {
		if (*o == 1) {
			o++;
			continue;
		}
		if (o + 1 >= end || o[1] < 2)
			break;
		if (*o == kind)
			return o;
		o += o[1];
	}
	return NULL;
}

/* The window scale option of a captured segment, -1 if none. */
static int captured_wscale(const struct rte_mbuf *m)
{
	const u8_t *o = captured_opt(m, 3);

	return o != NULL && o[1] == 3 ? o[2] : -1;
}

/* RFC 7323 window scaling: a peer that offers it gets ours back, an
   unscaled window in the SYN-ACK and then the whole TCP_WND, announced
   in units of 2^TCP_RCV_SCALE; its own window is scaled. */
static void test_tcp_window_scale(void)
{
	static const u8_t opts[] = { 2, 4, 0x05, 0xb4, 1, 3, 3, 7 };	/* MSS, NOP, WS 7 */
	struct tcp_pcb *lpcb;
	struct test_tcp_info info;
	struct rte_mbuf *m;

	test_conn_reset(&c);
	lpcb = tcp_new();
	tcp_bind(lpcb, IP_ANY_TYPE, c.local_port);
	tcp_listen(lpcb);
	tcp_arg(lpcb, &app);
	tcp_accept(lpcb, test_app_accept);
	c.seq = 1000;
	c.ack = 0;
	send_with_options(TCP_SYN, opts, sizeof(opts));
	m = test_netif_pop_tx(&tn);
	TEST_ASSERT(m != NULL && test_tcp_decode(m, &info) == 0 &&
		    info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK");
	TEST_ASSERT_EQ(captured_wscale(m), TCP_RCV_SCALE, "our scale offered back");
	TEST_ASSERT_EQ(info.wnd, RTE_MIN(TCP_WND, 0xffff), "SYN-ACK window not scaled");
	rte_pktmbuf_free(m);

	c.seq++;
	c.ack = info.seq + 1;
	c.wnd = 1000;	/* x 128 */
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(app.pcb != NULL, "accepted");
	TEST_ASSERT_EQ(app.pcb->rcv_wnd, TCP_WND, "the whole window");
	TEST_ASSERT_EQ(app.pcb->snd_wnd, 1000 << 7, "peer's window scaled");

	app.hold = 1;
	test_conn_send(&c, TCP_ACK | TCP_PSH, "x", 1);
	tcp_fasttmr();
	while (test_conn_pop_tx(&c, &info))
		;
	TEST_ASSERT_EQ(info.wnd, (TCP_WND - 1) >> TCP_RCV_SCALE,
		       "window announced scaled, no more than there is");
	c.wnd = 65535;
	test_tcp_remove_all();
}

static void spin_us(uint64_t us)
{
	uint64_t end = sys_now_us() + us;

	while (sys_now_us() < end)
		;
}

static const u8_t sack_perm[] = { 2, 4, 0x05, 0xb4, 4, 2, 1, 1 };

/* Accept a connection whose SYN carries opts (e.g. SACK permitted), the
   peer's ACK rtt_us after our SYN-ACK. */
static int accept_with_options(const u8_t *opts, u16_t optlen, uint64_t rtt_us)
{
	struct test_tcp_info info;
	struct tcp_pcb *lpcb;

	test_conn_reset(&c);
	lpcb = tcp_new();
	tcp_bind(lpcb, IP_ANY_TYPE, c.local_port);
	tcp_listen(lpcb);
	tcp_arg(lpcb, &app);
	tcp_accept(lpcb, test_app_accept);
	c.seq = 1000;
	c.ack = 0;
	send_with_options(TCP_SYN, opts, optlen);
	if (!test_conn_pop_tx(&c, &info) || info.flags != (TCP_SYN | TCP_ACK))
		return 0;
	spin_us(rtt_us);
	c.seq++;
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	return app.pcb != NULL;
}

/* The window field counts units of 2^TCP_RCV_SCALE bytes: once rcv_nxt
   has moved by less than one, the edge it announces cannot stay where it
   was (RFC 7323 2.4).  It goes forward while the window has the room, as
   a reader that keeps up leaves it; and back, by less than a unit, when a
   stalled reader leaves none: what is announced is accepted, to the last
   byte.  Rounded up whatever the room, the edge went back all the same,
   and past the window's end. */
static void test_tcp_scaled_window_edge(void)
{
	static const u8_t opts[] = { 2, 4, 0x05, 0xb4, 1, 3, 3, 7 };	/* MSS, NOP, WS 7 */
	struct test_tcp_info info;
	struct tcp_pcb *pcb;
	char data[100] = { 0 };
	u32_t edge, last, end;
	int hold, i, acks;

	for (hold = 0; hold <= 1; hold++) {
		TEST_ASSERT(accept_with_options(opts, sizeof(opts), 0), "open");
		pcb = app.pcb;
		TEST_ASSERT_EQ(pcb->rcv_wnd, TCP_WND, "scaled");
		app.hold = hold;
		edge = last = c.seq;
		for (i = 0; i < 20; i++) {
			test_conn_send(&c, TCP_ACK | TCP_PSH, data, sizeof(data));
			tcp_fasttmr();
			end = pcb->rcv_nxt + pcb->rcv_wnd;
			for (acks = 0; test_conn_pop_tx(&c, &info); acks++) {
				edge = info.ack + ((u32_t)info.wnd << TCP_RCV_SCALE);
				TEST_ASSERT(TCP_SEQ_LEQ(edge, end), "no more announced than is accepted");
				if (hold)
					TEST_ASSERT(end - edge < (1U << TCP_RCV_SCALE),
						    "nor less than there is, short of a unit");
				else
					TEST_ASSERT(TCP_SEQ_GEQ(edge, last), "the edge does not move back");
				last = edge;
			}
			TEST_ASSERT(acks > 0, "acknowledged");
		}
		test_conn_send_raw(&c, edge - sizeof(data), c.ack, TCP_ACK, c.wnd, data, sizeof(data));
		TEST_ASSERT(pcb->ooseq != NULL && pcb->ooseq->len == sizeof(data),
			    "a segment that ends at the edge is taken whole");
		test_netif_drop_tx(&tn);
		test_tcp_remove_all();
	}
}

/* Two segments of one flight lost (each once), the second with a single
   segment behind it.  The peer acknowledges every segment it gets, with
   SACK blocks for what lies above the first gap.  Recovery resends both
   holes -- the second once the segment behind it is SACKed (RACK) or on
   the partial ACK of the first (NewReno) -- without the retransmission
   timer, which never runs here.  Reno left recovery on that partial ACK, and one segment
   behind the hole makes too few duplicate ACKs to start another. */
static void sack_recovery(int with_sack)
{
	enum { NSEG = 24 };
	static const u8_t no_sack[] = { 2, 4, 0x05, 0xb4 };
	static char buf[NSEG * 1460];
	u8_t got[NSEG] = { 0 }, lost[NSEG] = { 0 }, sent[NSEG] = { 0 };
	struct test_tcp_info info;
	u32_t base, mss;
	int round;

	TEST_ASSERT(with_sack ? accept_with_options(sack_perm, sizeof(sack_perm), 0)
			      : accept_with_options(no_sack, sizeof(no_sack), 0), "open");
	TEST_ASSERT_EQ(!!(app.pcb->flags & TF_SACK), with_sack, "SACK negotiated as asked");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	base = c.ack;
	lost[3] = lost[NSEG - 2] = 1;	/* the second with one segment behind it */
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, NSEG * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	app.pcb->cwnd = NSEG * mss;	/* one flight */
	app.pcb->recover = app.pcb->lastack + 0x80000000u;	/* the last recovery 2 GB back */
	tcp_output(app.pcb);
	for (round = 0; round < 200 && app.sent_bytes < NSEG * mss; round++) {
		u8_t opts[4 + 3 * 8];
		u32_t cum, i, n = 0;

		if (!test_conn_pop_tx(&c, &info))
			break;		/* nothing in flight: stalled */
		if (info.len == 0)
			continue;
		i = (info.seq - base) / mss;
		if (i < NSEG)
			sent[i]++;
		if (i < NSEG && lost[i]) {
			lost[i] = 0;	/* this copy is dropped, the next arrives */
			continue;
		}
		if (i < NSEG)
			got[i] = 1;
		for (cum = 0; cum < NSEG && got[cum]; cum++)
			;
		c.ack = base + cum * mss;
		/* SACK blocks: runs of received segments above the gap */
		opts[0] = opts[1] = 1;
		opts[2] = 5;
		for (i = cum; i < NSEG && n < 3; i++) {
			u32_t l, r;

			if (!got[i])
				continue;
			l = base + i * mss;
			while (i < NSEG && got[i])
				i++;
			r = base + i * mss;
			l = rte_cpu_to_be_32(l);
			r = rte_cpu_to_be_32(r);
			memcpy(opts + 4 + 8 * n, &l, 4);
			memcpy(opts + 8 + 8 * n, &r, 4);
			n++;
		}
		opts[3] = (u8_t)(2 + 8 * n);
		if (n > 0 && with_sack)
			send_with_options(TCP_ACK, opts, (u16_t)(4 + 8 * n));
		else
			test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, c.wnd, NULL, 0);
	}
	TEST_ASSERT_EQ(app.sent_bytes, NSEG * mss, "everything acknowledged, no timeout");
	for (round = 0; round < NSEG; round++)
		TEST_ASSERT_EQ(sent[round], round == 3 || round == NSEG - 2 ? 2 : 1,
			       "only the holes resent");
	{
		struct tcp_conn_info ti;

		/* SACKed, then cumulatively acknowledged: not reordering */
		tcp_get_info(app.pcb, &ti);
		TEST_ASSERT_EQ(ti.reordering, 0, "loss taken for loss");
	}
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

static void test_tcp_sack_recovery(void)
{
	sack_recovery(1);
}

static void test_tcp_newreno_recovery(void)
{
	sack_recovery(0);
}

/* Two segments outstanding, the first lost: the one duplicate ACK the
   second brings is enough (RFC 5827 early retransmit), no timer needed. */
static void test_tcp_early_retransmit(void)
{
	static char buf[2 * 1460];
	struct test_tcp_info info, first;
	u32_t mss, srtt;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 2 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &first), "first segment (lost)");
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "second segment");
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "nothing more");
	/* the second arrives: a duplicate ACK for the first */
	test_conn_send_raw(&c, c.seq, first.seq, TCP_ACK, c.wnd, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "retransmitted at once");
	TEST_ASSERT_EQ(info.seq, first.seq, "the lost one");
	/* the ACK for the resend covers the second too, which waited behind
	   the hole: no RTT sample from it (it was sent once, but the ACK came
	   for the resend) */
	srtt = app.pcb->srtt_us;
	spin_us(30 * 1000);
	c.ack = first.seq + 2 * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 2 * mss, "all acknowledged");
	TEST_ASSERT_EQ(app.pcb->srtt_us, srtt, "no RTT sample");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* Run the instance's timers for up to max_us, until something is sent. */
static int run_timers_until_tx(struct test_tcp_info *info, uint64_t max_us)
{
	uint64_t end = sys_now_us() + max_us;

	do {
		sys_check_timeouts();
		if (test_conn_pop_tx(&c, info))
			return 1;
	} while (sys_now_us() < end);
	return 0;
}

/* SACK block [l, r) on an ACK for c.ack */
static void send_sack(u32_t l, u32_t r)
{
	u8_t opts[12] = { 1, 1, 5, 10 };

	l = rte_cpu_to_be_32(l);
	r = rte_cpu_to_be_32(r);
	memcpy(opts + 4, &l, 4);
	memcpy(opts + 8, &r, 4);
	send_with_options(TCP_ACK, opts, sizeof(opts));
}

/* The last two segments of a flight lost: no duplicate ACK comes at all.
   A tail loss probe (RFC 8985 7) resends the last one after about two
   RTTs; its SACK shows the other missing and RACK resends it -- long
   before the retransmission timeout, which never runs here. */
static void test_tcp_tail_loss_probe(void)
{
	static char buf[4 * 1460];
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	u32_t base, mss, ssthresh;
	int i;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 0), "open");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	base = c.ack;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 4 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	app.pcb->cwnd = 4 * mss;
	tcp_output(app.pcb);
	for (i = 0; i < 4; i++)
		TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == mss, "flight sent");
	c.ack = base + 2 * mss;	/* the first two arrive */
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "nothing resent yet");

	TEST_ASSERT(run_timers_until_tx(&info, 100 * 1000), "probe sent");
	TEST_ASSERT_EQ(info.seq, base + 3 * mss, "the last segment probes");
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "a single probe");

	/* its ACK, later than the minimum RTT, SACKs it: the other is lost */
	spin_us(1000);
	send_sack(base + 3 * mss, base + 4 * mss);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) || run_timers_until_tx(&info, 100 * 1000),
		    "hole resent");
	TEST_ASSERT_EQ(info.seq, base + 2 * mss, "the hole");
	TEST_ASSERT(app.pcb->flags & TF_INFR, "in recovery");
	TEST_ASSERT_EQ(app.pcb->recover, base + 4 * mss, "until the flight is acknowledged");
	c.ack = base + 4 * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 4 * mss, "all acknowledged");
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.tlps, 1, "one probe");
	TEST_ASSERT_EQ(ti.recoveries, 1, "one recovery");
	TEST_ASSERT_EQ(ti.timeouts, 0, "no RTO");
	TEST_ASSERT_EQ(ti.segs_retrans, 2, "two resent");
	TEST_ASSERT_EQ(ti.in_recovery, 0, "recovery over");

	/* recovery was the congestion response: an ACK past the probe is no
	   second one (RFC 8985 7.4.1) */
	ssthresh = app.pcb->ssthresh;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.seq == base + 4 * mss, "sent");
	c.ack = base + 5 * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 5 * mss, "acknowledged");
	TEST_ASSERT_EQ(app.pcb->ssthresh, ssthresh, "one congestion response");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* A tail loss probe leaves under a window made to fit it.  That it filled
   that one says nothing of the connection's: a flight that was a fraction
   of the window does not grow it on the probe's ACK (RFC 7661). */
static void test_tcp_tlp_not_cwnd_limited(void)
{
	static char buf[3 * 1460];
	struct test_tcp_info info;
	u32_t base, mss, cwnd;
	int i;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 0), "open");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	base = c.ack;
	cwnd = app.pcb->cwnd;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 3 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	for (i = 0; i < 3; i++)
		TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == mss, "flight sent");
	TEST_ASSERT(!app.pcb->cwnd_limited, "three segments of a window of ten");
	c.ack = base + mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(run_timers_until_tx(&info, 500 * 1000), "probe sent");
	TEST_ASSERT_EQ(info.seq, base + 2 * mss, "the last segment probes");
	TEST_ASSERT(!app.pcb->cwnd_limited, "the probe's window was not the connection's");
	/* the original had arrived as well */
	c.ack = base + 3 * mss;
	send_sack(base + 2 * mss, base + 3 * mss);
	TEST_ASSERT_EQ(app.sent_bytes, 3 * mss, "all acknowledged");
	TEST_ASSERT_EQ(app.pcb->cwnd, cwnd, "no growth");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* A PTO past the RTO is brought forward to it (RFC 8985 7.2), not given
   up: an 800 ms RTT makes a 1.6 s PTO against a 1.5 s RTO. */
static void test_tcp_tlp_long_rtt(void)
{
	static char buf[2 * 1460];
	struct test_tcp_info info;
	u32_t mss;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 0), "open");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	app.pcb->srtt_us = 800 * 1000;
	app.pcb->rttvar_us = 10 * 1000;
	app.pcb->rto = tcp_rto_ticks(app.pcb);
	TEST_ASSERT_EQ(app.pcb->rto, 3, "a 1.5 s RTO");
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 2 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	while (test_conn_pop_tx(&c, &info))
		;
	TEST_ASSERT(dpip_timer_pending(&app.pcb->xmit_timer), "a probe on a long path");
	TEST_ASSERT(app.pcb->xmit_timer.expire - rte_get_timer_cycles() <= rte_get_timer_hz(),
		    "before the soonest RTO, (3-0-1) ticks");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* The probe timer armed for a flight does not probe once a SACK has shown
   a hole -- a pure SACK ACK leaves the timer be -- or recovery has begun:
   RACK resends the hole, and a probe would only add to recovery. */
static void test_tcp_tlp_yields_to_rack(void)
{
	static char buf[3 * 1460];
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	u32_t base, mss;
	int i;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 0), "open");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	base = c.ack;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 3 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	app.pcb->cwnd = 3 * mss;
	tcp_output(app.pcb);
	for (i = 0; i < 3; i++)
		TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == mss, "flight sent");
	TEST_ASSERT(dpip_timer_pending(&app.pcb->xmit_timer), "probe timer armed");

	/* the first is lost, the other two SACKed past the reordering window:
	   RACK resends the hole at once and recovery begins */
	spin_us(1000);
	send_sack(base + mss, base + 3 * mss);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) || run_timers_until_tx(&info, 100 * 1000),
		    "hole resent");
	TEST_ASSERT_EQ(info.seq, base, "the hole");
	TEST_ASSERT(app.pcb->flags & TF_INFR, "in recovery");
	/* the probe's time comes and goes */
	TEST_ASSERT(!run_timers_until_tx(&info, 20 * 1000), "no probe in recovery");
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.tlps, 0, "no probe");
	TEST_ASSERT_EQ(ti.segs_retrans, 1, "the hole only");
	c.ack = base + 3 * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 3 * mss, "all acknowledged");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* RACK (RFC 8985 6): one segment SACKed above a hole is not yet a loss --
   it may be reordering -- until a quarter of the minimum RTT has passed
   since the hole was sent; the reordering timer then resends it. */
static void test_tcp_rack_reorder_window(void)
{
	static char buf[2 * 1460];
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	u32_t base, mss;
	int i;

	/* an RTT of 20 ms: a 5 ms reordering window */
	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 20 * 1000), "open");
	TEST_ASSERT(tcp_minwin_get(&app.pcb->min_rtt) >= 20 * 1000, "RTT measured");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	base = c.ack;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 2 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	for (i = 0; i < 2; i++)
		TEST_ASSERT(test_conn_pop_tx(&c, &info), "two sent");
	spin_us(20 * 1000);	/* the RTT stays 20 ms: SACKs are timed too */
	send_sack(base + mss, base + 2 * mss);	/* the second arrived first */
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "not at once: may be reordering");
	TEST_ASSERT(run_timers_until_tx(&info, 100 * 1000), "resent on the RACK timer");
	TEST_ASSERT_EQ(info.seq, base, "the hole");
	c.ack = base + 2 * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 2 * mss, "all acknowledged");

	/* the same, but the first arrives within the window: reordering */
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 2 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	for (i = 0; i < 2; i++)
		TEST_ASSERT(test_conn_pop_tx(&c, &info), "two sent");
	spin_us(20 * 1000);
	send_sack(base + 3 * mss, base + 4 * mss);
	c.ack = base + 4 * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 4 * mss, "all acknowledged");
	TEST_ASSERT(!run_timers_until_tx(&info, 20 * 1000), "nothing resent");
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.reordering, 1, "reordering seen");
	TEST_ASSERT_EQ(ti.segs_retrans, 1, "only the first hole resent");
	TEST_ASSERT_EQ(ti.recoveries, 1, "one recovery");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* The second segment lost; one ACK acknowledges the first and SACKs the
   fifth and the third, most recent block first (RFC 2018 4): nothing
   arrived out of order. */
static void test_tcp_sack_blocks_one_ack(void)
{
	static char buf[5 * 1460];
	u8_t opts[20] = { 1, 1, 5, 18 };
	struct tcp_conn_info ti;
	u32_t base, mss, edges[4];

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 0), "open");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	base = c.ack;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 5 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	app.pcb->cwnd = 5 * mss;
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_drain_tx(&c, NULL) == 5, "five sent");
	c.ack = base + mss;
	edges[0] = rte_cpu_to_be_32(base + 4 * mss);
	edges[1] = rte_cpu_to_be_32(base + 5 * mss);
	edges[2] = rte_cpu_to_be_32(base + 2 * mss);
	edges[3] = rte_cpu_to_be_32(base + 3 * mss);
	memcpy(opts + 4, edges, sizeof(edges));
	send_with_options(TCP_ACK, opts, sizeof(opts));
	TEST_ASSERT_EQ(app.pcb->sacked_segs, 2, "both SACKed");
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.reordering, 0, "no reordering");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* In recovery, the reordering timer finds two more holes after the window
   was spent on new data.  It delivered nothing, so the window stays (RFC
   9937; for BBR too, as in Linux): both go out in the room their loss
   left, not an RTT later. */
static void rack_timer_in_recovery(const char *cc)
{
	static char buf[14 * 1460];
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	u32_t base, mss;
	int i;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 20 * 1000), "open");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	base = c.ack;
	/* reordering seen: a reordering window even in recovery */
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 2 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	for (i = 0; i < 2; i++)
		TEST_ASSERT(test_conn_pop_tx(&c, &info), "two sent");
	spin_us(20 * 1000);
	send_sack(base + mss, base + 2 * mss);
	c.ack = base + 2 * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(app.pcb->rack_reo_seen, "reordering seen");

	/* chosen now: BBR has no pacing rate before its first ACK, so the
	   flight goes out at once, inside the reordering window */
	TEST_ASSERT_EQ(tcp_set_congestion_control(app.pcb, cc), ERR_OK, "cc");
	base = c.ack;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 10 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	app.pcb->cwnd = 10 * mss;
	tcp_output(app.pcb);
	for (i = 0; i < 10; i++)
		TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == mss, "flight sent");
	spin_us(20 * 1000);
	send_sack(base + mss, base + 5 * mss);
	TEST_ASSERT(run_timers_until_tx(&info, 100 * 1000), "first hole resent");
	TEST_ASSERT_EQ(info.seq, base, "the first hole");
	TEST_ASSERT(app.pcb->flags & TF_INFR, "in recovery");
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "nothing more");

	/* 7-9 arrive, 5 and 6 not yet: new data goes for them (BBR paces it) */
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 4 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	send_sack(base + 7 * mss, base + 10 * mss);
	for (i = 0; run_timers_until_tx(&info, 100 * 1000) && info.seq >= base + 10 * mss; i++)
		;
	TEST_ASSERT(i > 0, "new data sent");
	TEST_ASSERT_EQ(info.seq, base + 5 * mss, "the second hole, on the RACK timer");
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "and the third");
	TEST_ASSERT_EQ(info.seq, base + 6 * mss, "the third hole");
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "within the window");

	c.ack = base + 10 * mss + i * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	while (test_conn_pop_tx(&c, &info) || run_timers_until_tx(&info, 20 * 1000))
		;
	c.ack = base + 14 * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 16 * mss, "all acknowledged");
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.segs_retrans, 3, "each hole resent once");
	TEST_ASSERT_EQ(ti.recoveries, 1, "one recovery");
	TEST_ASSERT_EQ(ti.timeouts, 0, "no RTO");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

static void test_tcp_rack_timer_in_recovery(void)
{
	rack_timer_in_recovery("cubic");
}

static void test_tcp_bbr_rack_timer_in_recovery(void)
{
	rack_timer_in_recovery("bbr");
}

/* A poll loop that stalls for a second does not get the missed timer
   ticks replayed back to back: one tcp_tmr run, not four -- four take a
   connection through its RTO in microseconds. */
static void test_timers_no_catch_up(void)
{
	u32_t ticks;
	int i;

	sys_check_timeouts();
	spin_us(1100 * 1000);
	ticks = tcp_ticks;
	for (i = 0; i < 100; i++)
		sys_check_timeouts();
	TEST_ASSERT(tcp_ticks - ticks <= 1, "at most one slow timer tick");
}

/* A flight of nseg segments over a 20 ms RTT with 24 more queued behind,
   cwnd forced to the flight; the first is lost and the next three SACKed
   one ACK at a time.  The first two SACKs are not yet a loss (it may be
   reordering), but each takes a segment out of flight and lets a new one
   go (Limited Transmit, RFC 3042, from counting the pipe); the third
   starts recovery and the hole is resent.  The congestion control is cc;
   *firstseq the first sequence number. */
static void lose_first_of_flight(const char *cc, unsigned nseg, u32_t *firstseq)
{
	static char buf[44 * 1460];
	struct test_tcp_info info;
	u32_t base, mss;
	unsigned i;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 20 * 1000), "open");
	TEST_ASSERT_EQ(tcp_set_congestion_control(app.pcb, cc), ERR_OK, "cc");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	*firstseq = base = c.ack;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, (nseg + 24) * mss, TCP_WRITE_FLAG_COPY),
		       ERR_OK, "write");
	app.pcb->cwnd = nseg * mss;
	tcp_output(app.pcb);
	for (i = 0; i < nseg; i++)
		TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.seq == base + i * mss, "flight");
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "cwnd-limited");
	spin_us(20 * 1000);	/* the RTT stays 20 ms: SACKs are timed too */
	for (i = 1; i <= 2; i++) {
		send_sack(base + mss, base + (i + 1) * mss);
		TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.seq == base + (nseg + i - 1) * mss,
			    "limited transmit");
		TEST_ASSERT(!test_conn_pop_tx(&c, &info), "one segment");
	}
	TEST_ASSERT(!(app.pcb->flags & TF_INFR), "not yet a loss");
	send_sack(base + mss, base + 4 * mss);
	TEST_ASSERT(app.pcb->flags & TF_INFR, "recovery");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.seq == base, "hole resent");
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "only the hole");
}

/* Six segments out over a 20 ms path, an RTT ago; the first at c.ack. */
static int sack_flight(void)
{
	static char buf[6 * 1460];
	struct test_tcp_info info;
	int i;

	if (!accept_with_options(sack_perm, sizeof(sack_perm), 20 * 1000))
		return 0;
	tcp_nagle_disable(app.pcb);
	if (tcp_write(app.pcb, buf, (u16_t)(6 * app.pcb->mss), TCP_WRITE_FLAG_COPY) != ERR_OK)
		return 0;
	app.pcb->cwnd = 6 * app.pcb->mss;
	tcp_output(app.pcb);
	for (i = 0; i < 6; i++)
		if (!test_conn_pop_tx(&c, &info))
			return 0;
	spin_us(20 * 1000);
	return 1;
}

/* The peer SACKs the last five of sack_flight(), the first is lost twice
   (the fast retransmission too). */
static void sack_all_but_first(u32_t *firstseq)
{
	struct test_tcp_info info;
	u32_t base, mss;

	TEST_ASSERT(sack_flight(), "flight");
	mss = app.pcb->mss;
	*firstseq = base = c.ack;
	send_sack(base + mss, base + 6 * mss);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.seq == base, "fast retransmission");
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "only the hole");
}

/* Fire the retransmission timer; the first segment it sends. */
static int rto_fires(struct test_tcp_info *info)
{
	int ticks;

	for (ticks = 0; ticks < 20; ticks++) {
		tcp_slowtmr();
		if (test_conn_pop_tx(&c, info))
			return 1;
	}
	return 0;
}

/* Six segments out, the 1st and 4th lost, and lost again when resent;
   the RTO fires.  It resends the holes, not what the peer SACKed (RFC 8985
   6.3): once the first is acknowledged slow start lets two segments go,
   and the second hole is the only one -- the 5th and 6th stay delivered. */
static void test_tcp_rto_keeps_sack(void)
{
	u8_t opts[20] = { 1, 1, 5, 18 };
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	u32_t base, mss, edges[4];

	TEST_ASSERT(sack_flight(), "flight");
	mss = app.pcb->mss;
	base = c.ack;
	edges[0] = rte_cpu_to_be_32(base + mss);
	edges[1] = rte_cpu_to_be_32(base + 3 * mss);
	edges[2] = rte_cpu_to_be_32(base + 4 * mss);
	edges[3] = rte_cpu_to_be_32(base + 6 * mss);
	memcpy(opts + 4, edges, sizeof(edges));
	send_with_options(TCP_ACK, opts, sizeof(opts));
	TEST_ASSERT_EQ(test_conn_drain_tx(&c, NULL), 2, "both holes resent (and lost)");

	/* the timer is driven by hand: let the resends age past an RTT and
	   the reordering window, as they would before a real RTO */
	spin_us(30 * 1000);
	TEST_ASSERT(rto_fires(&info), "RTO");
	TEST_ASSERT_EQ(info.seq, base, "the first hole");
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "one segment: cwnd is one");
	c.ack = base + 3 * mss;
	send_sack(base + 4 * mss, base + 6 * mss);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.seq == base + 3 * mss, "the second hole");
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "nothing SACKed resent");
	c.ack = base + 6 * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 6 * mss, "all acknowledged");
	TEST_ASSERT(!(app.pcb->flags & TF_RTO), "RTO recovery over");
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.segs_retrans, 4, "each hole twice, nothing else");
	TEST_ASSERT_EQ(ti.timeouts, 1, "one RTO");
	test_tcp_remove_all();
}

/* RTO recovery, no reordering seen: one segment SACKed above a hole is
   enough, the reordering window is zero (RFC 8985 6.2) as in fast
   recovery -- the hole is resent at once, not on the RACK timer. */
static void test_tcp_rto_no_reo_wnd(void)
{
	static char buf[3 * 1460];
	struct test_tcp_info info;
	u32_t base, mss;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 20 * 1000), "open");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	base = c.ack;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 3 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	app.pcb->cwnd = 3 * mss;
	tcp_output(app.pcb);
	TEST_ASSERT_EQ(test_conn_drain_tx(&c, NULL), 3, "flight sent");
	spin_us(30 * 1000);
	TEST_ASSERT(rto_fires(&info), "RTO");
	TEST_ASSERT_EQ(info.seq, base, "the first");
	c.ack = base + mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.seq == base + mss, "the second resent");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.seq == base + 2 * mss, "the third resent");
	/* past the minimum RTT, or the SACK of a resend proves nothing */
	spin_us(25 * 1000);
	send_sack(base + 2 * mss, base + 3 * mss);
	TEST_ASSERT(app.pcb->flags & TF_RTO, "in RTO recovery");
	TEST_ASSERT_EQ(app.pcb->sacked_segs, 1, "one SACKed");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.seq == base + mss, "the hole at once");
	c.ack = base + 3 * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 3 * mss, "all acknowledged");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* The peer acknowledges up to a segment it had SACKed and stops there: it
   dropped what it SACKed (reneging, RFC 2018 8).  The RTO then resends it
   all, from the cumulative ACK. */
static void test_tcp_rto_reneging(void)
{
	struct test_tcp_info info;
	u32_t base, mss;
	int n = 1;

	base = 0;	/* set by the helper, unless it fails first */
	sack_all_but_first(&base);
	mss = app.pcb->mss;
	c.ack = base + 2 * mss;		/* 0 and 1 arrive; 2-5 reneged */
	test_conn_send(&c, TCP_ACK, NULL, 0);
	test_netif_drop_tx(&tn);
	TEST_ASSERT(app.pcb->unacked && (app.pcb->unacked->flags & TF_SEG_SACKED), "SACKed head");
	TEST_ASSERT(rto_fires(&info), "RTO");
	TEST_ASSERT_EQ(info.seq, base + 2 * mss, "from the cumulative ACK");
	/* each ACK lets the next one go: all four resent */
	while (info.seq < base + 5 * mss) {
		c.ack = info.seq + info.len;
		test_conn_send(&c, TCP_ACK, NULL, 0);
		if (!test_conn_pop_tx(&c, &info))
			break;
		n++;
	}
	TEST_ASSERT_EQ(n, 4, "the reneged segments resent");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* Nagle is for new data.  A small segment lost twice, with the one after
   it SACKed: the RTO moves it alone back to unsent, where it looked like a
   small write behind unacknowledged data and waited -- for the next
   timeout, twice as far, to requeue the SACKed one as reneged. */
static void test_tcp_rto_not_held_by_nagle(void)
{
	static char buf[1460];
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	u32_t base, mss;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 20 * 1000), "open");
	TEST_ASSERT(!tcp_nagle_disabled(app.pcb), "Nagle on");
	mss = app.pcb->mss;
	base = c.ack;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 100, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == 100, "a small segment (lost)");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == mss, "a full one");
	spin_us(20 * 1000);
	send_sack(base + 100, base + 100 + mss);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) || run_timers_until_tx(&info, 500 * 1000),
		    "RACK resends the first (lost too)");
	TEST_ASSERT(info.seq == base && info.len == 100, "the hole");
	TEST_ASSERT(rto_fires(&info), "RTO");
	TEST_ASSERT(info.seq == base && info.len == 100, "the hole again");
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.timeouts, 1, "on the first timeout");
	c.ack = base + 100 + mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 100 + mss, "all acknowledged");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* Reordering taken for loss: the first of six segments is late, the other
   five SACKed; RACK resends it, the original arrives, then the resend, and
   the peer's D-SACK says it got it twice.  Every resend of the episode was
   needless: cwnd and ssthresh come back (RFC 3708). */
static void test_tcp_undo_spurious(void)
{
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	u32_t base, mss, cwnd, ssthresh;

	TEST_ASSERT(sack_flight(), "flight");
	mss = app.pcb->mss;
	base = c.ack;
	cwnd = app.pcb->cwnd;
	ssthresh = app.pcb->ssthresh;
	send_sack(base + mss, base + 6 * mss);
	TEST_ASSERT(app.pcb->flags & TF_INFR, "taken for a loss");
	TEST_ASSERT(app.pcb->ssthresh < ssthresh, "window cut");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.seq == base, "resent");
	c.ack = base + 6 * mss;		/* the late original */
	test_conn_send(&c, TCP_ACK, NULL, 0);
	send_sack(base, base + mss);	/* the resend: a duplicate */
	TEST_ASSERT_EQ(app.pcb->ssthresh, ssthresh, "ssthresh back");
	TEST_ASSERT(app.pcb->cwnd >= cwnd, "cwnd back");
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.undos, 1, "counted");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* A real loss: the resend is not D-SACKed, nothing is undone. */
static void test_tcp_no_undo_on_loss(void)
{
	struct tcp_conn_info ti;
	u32_t base, mss, ssthresh;

	base = 0;	/* set by the helper, unless it fails first */
	lose_first_of_flight("reno", 20, &base);
	TEST_ASSERT(app.pcb != NULL && (app.pcb->flags & TF_INFR), "in recovery");
	mss = app.pcb->mss;
	ssthresh = app.pcb->ssthresh;
	c.ack = base + 22 * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	send_sack(base + 21 * mss, base + 22 * mss);	/* a D-SACK, but not for the resend */
	TEST_ASSERT_EQ(app.pcb->ssthresh, ssthresh, "kept");
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.undos, 0, "nothing undone");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* A timeout in fast recovery, the retransmission lost too: the window
   falls to one segment, but the loss was answered when recovery began (as
   Linux's tcp_enter_loss).  ssthresh is not cut again, from PRR's reduced
   window, and the undo state still holds the window from before the loss:
   when D-SACKs report both resends needless it comes back. */
static void test_tcp_rto_in_recovery(void)
{
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	u32_t base, mss;

	base = 0;	/* set by the helper, unless it fails first */
	lose_first_of_flight("cubic", 20, &base);
	TEST_ASSERT(app.pcb != NULL && (app.pcb->flags & TF_INFR), "in recovery");
	mss = app.pcb->mss;
	TEST_ASSERT_EQ(app.pcb->ssthresh, 14 * mss, "recovery's ssthresh");
	TEST_ASSERT(rto_fires(&info), "RTO");
	TEST_ASSERT(info.seq == base && !test_conn_pop_tx(&c, &info), "the hole again, alone");
	TEST_ASSERT(!(app.pcb->flags & TF_INFR) && (app.pcb->flags & TF_RTO), "RTO recovery");
	TEST_ASSERT_EQ(app.pcb->cwnd, mss, "one segment");
	TEST_ASSERT_EQ(app.pcb->ssthresh, 14 * mss, "no second reduction");
	TEST_ASSERT_EQ(app.pcb->undo_cwnd, 20 * mss, "the window before the loss remembered");

	/* the original was only late; then both resends arrive */
	c.ack = app.pcb->snd_nxt;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	send_sack(base, base + mss);
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.undos, 0, "one of two resends reported");
	send_sack(base, base + mss);
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.undos, 1, "both: undone");
	TEST_ASSERT_EQ(app.pcb->ssthresh, TCP_SND_BUF, "ssthresh from before the loss");
	TEST_ASSERT(app.pcb->cwnd >= 20 * mss, "cwnd from before the loss");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* The same without SACK: NewReno's recovery halved ssthresh; a timeout in
   it does not compute another from the window the duplicate ACKs inflated. */
static void test_tcp_rto_in_newreno_recovery(void)
{
	static const u8_t no_sack[] = { 2, 4, 0x05, 0xb4 };
	static char buf[10 * 1460];
	struct test_tcp_info info;
	u32_t base, mss;
	s16_t rto;
	int i;

	TEST_ASSERT(accept_with_options(no_sack, sizeof(no_sack), 20 * 1000), "open");
	TEST_ASSERT_EQ(tcp_set_congestion_control(app.pcb, "reno"), ERR_OK, "reno");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	base = c.ack;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, (u16_t)(10 * mss), TCP_WRITE_FLAG_COPY), ERR_OK,
		       "write");
	app.pcb->cwnd = 10 * mss;
	tcp_output(app.pcb);
	TEST_ASSERT_EQ(test_conn_drain_tx(&c, NULL), 10, "flight");
	for (i = 0; i < 3; i++)
		test_conn_send_raw(&c, c.seq, base, TCP_ACK, c.wnd, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.seq == base, "fast retransmission (lost)");
	TEST_ASSERT(app.pcb->flags & TF_INFR, "in recovery");
	TEST_ASSERT_EQ(app.pcb->ssthresh, 5 * mss, "halved");
	rto = app.pcb->rto;
	TEST_ASSERT(rto_fires(&info) && info.seq == base, "RTO");
	TEST_ASSERT_EQ(app.pcb->cwnd, mss, "one segment");
	TEST_ASSERT_EQ(app.pcb->ssthresh, 5 * mss, "no second reduction");
	TEST_ASSERT_EQ(app.pcb->rto, 2 * rto, "backed off once: not for the fast retransmission");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* A D-SACK -- the peer got a segment twice -- widens RACK's reordering
   window by a quarter of the minimum RTT, once per round (RFC 8985 6.2). */
static void test_tcp_rack_dsack(void)
{
	static char buf[2 * 1460];
	u32_t base, mss;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 0), "open");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	base = c.ack;
	TEST_ASSERT_EQ(app.pcb->rack_reo_mult, 1, "a quarter to begin with");
	tcp_write(app.pcb, buf, (u16_t)(2 * mss), TCP_WRITE_FLAG_COPY);
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_drain_tx(&c, NULL) == 2, "two sent");
	c.ack = base + mss;
	send_sack(base, base + mss);	/* below the ACK: a D-SACK */
	TEST_ASSERT_EQ(app.pcb->rack_reo_mult, 2, "widened");
	send_sack(base, base + mss);
	TEST_ASSERT_EQ(app.pcb->rack_reo_mult, 2, "once per round");
	c.ack = base + 2 * mss;		/* the round is over */
	send_sack(base + mss, base + 2 * mss);
	TEST_ASSERT_EQ(app.pcb->rack_reo_mult, 3, "widened again");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* A segment found lost waits in unsent behind a closed window while the
   application writes: the new bytes go in a segment of their own at the
   end of the queue, not into the lost one, whose end lies below it (that
   numbered them over data already sent, and their own range was never
   sent: a hole nothing could fill).  Likewise the FIN. */
static void test_tcp_write_after_loss(void)
{
	static const char more[] = "abcdefghijk";	/* 12 bytes, the NUL too */
	static char buf[100];
	u8_t opts[20] = { 1, 1, 5, 18 };
	struct test_tcp_info info;
	u32_t base, edges[4];
	u32_t seg5 = 0, tail = 0, fin = 0;
	int i;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 20 * 1000), "open");
	tcp_nagle_disable(app.pcb);
	base = c.ack;
	for (i = 0; i < 10; i++) {
		TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 100, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
		tcp_output(app.pcb);
		TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == 100, "sent");
	}
	/* 1-4 and 6-9 arrived, 0 and 5 did not; the window closes */
	edges[0] = rte_cpu_to_be_32(base + 100);
	edges[1] = rte_cpu_to_be_32(base + 500);
	edges[2] = rte_cpu_to_be_32(base + 600);
	edges[3] = rte_cpu_to_be_32(base + 1000);
	memcpy(opts + 4, edges, sizeof(edges));
	c.wnd = 0;
	send_with_options(TCP_ACK, opts, sizeof(opts));
	TEST_ASSERT(app.pcb->flags & TF_INFR, "both lost");
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(tcp_write(app.pcb, more, sizeof(more), TCP_WRITE_FLAG_COPY), ERR_OK, "more");
	TEST_ASSERT_EQ(tcp_close(app.pcb), ERR_OK, "close");
	c.wnd = 65535;
	send_with_options(TCP_ACK, opts, sizeof(opts));	/* opens it */
	while (test_conn_pop_tx(&c, &info)) {
		if (info.seq == base + 500)
			seg5 = info.len;
		if (info.seq == base + 1000)
			tail = info.len;
		if (info.flags & TCP_FIN)
			fin = info.seq + info.len;
	}
	TEST_ASSERT_EQ(seg5, 100, "the lost segment resent as it was");
	TEST_ASSERT_EQ(tail, 12, "the new bytes at the end");
	TEST_ASSERT_EQ(fin, base + 1012, "the FIN after them");
	c.wnd = 65535;
	test_tcp_remove_all();
}

/* Reno halves the window on a loss, CUBIC keeps 0.7 of it (RFC 9438
   4.6). */
static void loss_response(const char *cc, u32_t num, u32_t den)
{
	u32_t base, mss;

	base = 0;	/* set by the helper, unless it fails first */
	lose_first_of_flight(cc, 20, &base);
	TEST_ASSERT(app.pcb != NULL && (app.pcb->flags & TF_INFR), "in recovery");
	mss = app.pcb->mss;
	TEST_ASSERT_EQ(app.pcb->ssthresh, 20 * mss * num / den, "ssthresh");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

static void test_tcp_cc_reno_loss(void)
{
	loss_response("reno", 1, 2);
}

static void test_tcp_cc_cubic_loss(void)
{
	loss_response("cubic", 7, 10);
}

/* Proportional rate reduction (RFC 9937): in recovery, new data goes out
   in proportion to what the ACKs deliver -- about one segment per two
   with Reno -- from the start, not in a burst once enough of the flight
   has drained below ssthresh.  At the end the window is ssthresh. */
static void test_tcp_prr(void)
{
	struct test_tcp_info info;
	u32_t base, mss;
	unsigned i, sent = 0, first = 0;

	base = 0;	/* set by the helper, unless it fails first */
	lose_first_of_flight("reno", 20, &base);
	TEST_ASSERT(app.pcb != NULL && (app.pcb->flags & TF_INFR), "in recovery");
	mss = app.pcb->mss;
	for (i = 4; i < 20; i++) {
		send_sack(base + mss, base + (i + 1) * mss);
		while (test_conn_pop_tx(&c, &info)) {
			TEST_ASSERT(info.seq >= base + 22 * mss, "new data only");
			if (sent++ == 0)
				first = i;
		}
	}
	/* 10/20 of what is delivered (two of the 22 were SACKed before), the
	   hole first: the first new segment on the 6th ACK; without PRR,
	   once the pipe fell below ssthresh, the 13th */
	TEST_ASSERT_EQ(first, 6, "new data from the first ACKs on");
	TEST_ASSERT(sent >= 6 && sent <= 9, "about half of what was delivered");
	c.ack = base + 22 * mss;	/* the flight and the limited transmits */
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(!(app.pcb->flags & TF_INFR), "recovery over");
	TEST_ASSERT_EQ(app.pcb->cwnd, 10 * mss, "window at ssthresh");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* RecoverFS is what a recovery may see delivered (RFC 9937 6.1): the
   flight less what was SACKed before it, which is not delivered again.
   22 segments out here, two SACKed before the ACK that SACKs a third and
   shows the first lost. */
static void test_tcp_prr_recover_fs(void)
{
	u32_t base = 0;		/* set by the helper, unless it fails first */

	lose_first_of_flight("reno", 20, &base);
	TEST_ASSERT(app.pcb != NULL && (app.pcb->flags & TF_INFR), "in recovery");
	TEST_ASSERT_EQ(app.pcb->prr_recover_fs, 20 * app.pcb->mss,
		       "the flight less the two SACKed before");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* The same when the reordering timer begins the recovery, no ACK: one of
   six SACKed by then. */
static void test_tcp_prr_recover_fs_timer(void)
{
	struct test_tcp_info info;
	u32_t base, mss;

	TEST_ASSERT(sack_flight(), "flight");
	base = c.ack;
	mss = app.pcb->mss;
	send_sack(base + mss, base + 2 * mss);
	TEST_ASSERT(!(app.pcb->flags & TF_INFR), "may be reordering");
	TEST_ASSERT(run_timers_until_tx(&info, 100 * 1000) && info.seq == base,
		    "the hole resent on the RACK timer");
	TEST_ASSERT(app.pcb->flags & TF_INFR, "recovery");
	send_sack(base + mss, base + 3 * mss);
	TEST_ASSERT_EQ(app.pcb->prr_recover_fs, 5 * mss, "the flight less the one SACKed before");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* RFC 7661: a sender that does not fill its window does not grow it. */
static void test_tcp_cc_app_limited(void)
{
	static char buf[1460];
	struct test_tcp_info info;
	u32_t cwnd;
	int i;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	tcp_nagle_disable(app.pcb);
	cwnd = app.pcb->cwnd;
	for (i = 0; i < 20; i++) {
		TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 100, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
		tcp_output(app.pcb);
		TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == 100, "sent");
		c.ack = info.seq + info.len;
		test_conn_send(&c, TCP_ACK, NULL, 0);
	}
	TEST_ASSERT_EQ(app.pcb->cwnd, cwnd, "window unchanged");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* HyStart++ (RFC 9406): slow start over a 20 ms path; when the RTT rises
   past 24 ms -- a queue building -- growth drops to a quarter, and five
   rounds later slow start ends there, with no loss to end it. */
static void test_tcp_hystart(void)
{
	static char buf[60000];
	static u32_t ends[1024];
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	u32_t base, n, i, css_cwnd = 0, before;
	int round, css_seen = 0;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	TEST_ASSERT_EQ(tcp_set_congestion_control(app.pcb, "reno"), ERR_OK, "reno");
	tcp_nagle_disable(app.pcb);
	base = c.ack;
	for (round = 0; round < 16 && app.pcb->hystart.state != 2; round++) {
		while (tcp_sndbuf(app.pcb) >= sizeof(buf) &&
		       tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY) == ERR_OK)
			;
		tcp_output(app.pcb);
		for (n = 0; n < RTE_DIM(ends) && test_conn_pop_tx(&c, &info); n++)
			ends[n] = info.seq + info.len;
		TEST_ASSERT(n > 0, "a round sent");
		/* the queue keeps growing while the window does: had the RTT
		   stayed put, a jittery sample below the CSS baseline would
		   rightly call the rise spurious and resume slow start */
		spin_us(round < 4 ? 20 * 1000 : (u32_t)(26 + round) * 1000);
		before = app.pcb->cwnd;
		for (i = 0; i < n; i++) {	/* every segment acknowledged */
			c.ack = ends[i];
			test_conn_send(&c, TCP_ACK, NULL, 0);
		}
		if (app.pcb->hystart.state == 1) {
			if (!css_seen)
				css_cwnd = before;
			css_seen = 1;
		}
	}
	TEST_ASSERT(css_seen, "conservative slow start on the rise");
	TEST_ASSERT_EQ(app.pcb->hystart.state, 2, "slow start over");
	TEST_ASSERT(app.pcb->ssthresh < TCP_SND_BUF, "ssthresh set by HyStart++");
	/* a quarter of the growth for five rounds: about 1.25^5, where slow
	   start would have doubled five times */
	TEST_ASSERT(app.pcb->ssthresh < 8 * css_cwnd, "slowed growth");
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.recoveries + ti.timeouts, 0, "no loss");
	(void)base;
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* Delivery rate: a flight acknowledged a segment per millisecond is
   delivered at a segment per millisecond, whatever the RTT. */
static void test_tcp_rate_sample(void)
{
	static char buf[10 * 1460];
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	u32_t base, mss, i;
	uint64_t want;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	base = c.ack;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, (u16_t)(10 * mss), TCP_WRITE_FLAG_COPY), ERR_OK,
		       "write");
	app.pcb->cwnd = 10 * mss;
	tcp_output(app.pcb);
	for (i = 0; i < 10; i++)
		TEST_ASSERT(test_conn_pop_tx(&c, &info), "flight");
	for (i = 1; i <= 10; i++) {
		spin_us(1000);
		c.ack = base + i * mss;
		test_conn_send(&c, TCP_ACK, NULL, 0);
	}
	tcp_get_info(app.pcb, &ti);
	want = (uint64_t)mss * 1000;
	TEST_ASSERT(ti.delivery_rate > want * 6 / 10 && ti.delivery_rate < want * 13 / 10,
		    "a segment per millisecond");
	TEST_ASSERT(ti.app_limited, "nothing more to send: application-limited");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* An ACK in the same microsecond as the send, before any RTT sample (a
   resent segment's ACK takes none): no sample, not a division by zero. */
static void test_tcp_rate_zero_interval(void)
{
	static struct tcp_pcb pcb;
	struct tcp_rate_sample rs = { .prior_us = 1 };

	memset(&pcb, 0, sizeof(pcb));
	pcb.delivered_us = 1;
	tcp_rate_gen(&pcb, &rs);
	TEST_ASSERT_EQ(rs.interval_us, 0, "no time elapsed: no sample");
	TEST_ASSERT_EQ(pcb.delivery_rate, 0, "rate untouched");
}

/* A pacing cap of 1 MB/s: a quantum leaves at once (two segments' worth
   at this rate), the rest one at a time on the pacing timer. */
static void test_tcp_pacing(void)
{
	static char buf[20 * 1460];
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	u32_t mss, n = 0;
	uint64_t start, end, elapsed;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	tcp_nagle_disable(app.pcb);
	tcp_set_max_pacing_rate(app.pcb, 1000 * 1000);
	mss = app.pcb->mss;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, (u16_t)(20 * mss), TCP_WRITE_FLAG_COPY), ERR_OK,
		       "write");
	app.pcb->cwnd = 20 * mss;
	start = sys_now_us();
	tcp_output(app.pcb);
	while (test_conn_pop_tx(&c, &info))
		n++;
	TEST_ASSERT(n >= 2 && n <= 3, "a quantum at once");
	end = start + 10 * 1000;
	while (sys_now_us() < end) {
		sys_check_timeouts();
		while (test_conn_pop_tx(&c, &info))
			n++;
	}
	/* at 1 MB/s a segment takes mss microseconds; after the quantum,
	   one at a time against the clock */
	elapsed = sys_now_us() - start;
	TEST_ASSERT(n <= 3 + elapsed / mss + 1, "no faster than the rate");
	TEST_ASSERT(n + 2 >= RTE_MIN(20U, (u32_t)(elapsed / mss)), "no slower");
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.pacing_rate, 1000 * 1000, "reported");
	tcp_set_max_pacing_rate(app.pcb, 0);
	tcp_output(app.pcb);
	while (test_conn_pop_tx(&c, &info))
		n++;
	TEST_ASSERT_EQ(n, 20, "uncapped: the rest at once");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

static err_t respond_on_recv(void *arg, struct tcp_pcb *pcb, struct rte_mbuf *p, err_t err)
{
	static char buf[8 * 1460];

	(void)arg;
	(void)err;
	if (p != NULL) {
		tcp_recved(pcb, rte_pktmbuf_pkt_len(p));
		rte_pktmbuf_free(p);
		tcp_write(pcb, buf, (u16_t)(8 * pcb->mss), TCP_WRITE_FLAG_COPY);
	}
	return ERR_OK;
}

static err_t accept_responding(void *arg, struct tcp_pcb *pcb, err_t err)
{
	err = test_app_accept(arg, pcb, err);
	if (err == ERR_OK)
		tcp_recv(pcb, respond_on_recv);
	return err;
}

/* The ACK that completes a passive open carries a request, answered from
   the recv callback.  The response is paced by the initial window over the
   handshake's RTT, not by the one byte the SYN|ACK was sent under: at that
   rate the first segment booked ten seconds, a gap no later ACK shortened. */
static void handshake_data_paced(const char *cc)
{
	struct test_tcp_info info;
	struct tcp_pcb *lpcb;
	uint64_t now;
	u32_t base, mss, sent = 0;

	test_conn_reset(&c);
	lpcb = tcp_new();
	tcp_bind(lpcb, IP_ANY_TYPE, c.local_port);
	tcp_listen(lpcb);
	TEST_ASSERT_EQ(tcp_set_congestion_control(lpcb, cc), ERR_OK, "cc");
	tcp_set_pacing(lpcb, 1);
	tcp_nagle_disable(lpcb);
	tcp_arg(lpcb, &app);
	tcp_accept(lpcb, accept_responding);
	c.seq = 1000;
	c.ack = 0;
	send_with_options(TCP_SYN, sack_perm, sizeof(sack_perm));
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN|ACK");
	spin_us(20 * 1000);
	c.seq++;
	c.ack = base = info.seq + 1;
	test_conn_send(&c, TCP_ACK | TCP_PSH, "request", 7);
	now = sys_now_us();
	TEST_ASSERT(app.pcb != NULL && app.pcb->state == ESTABLISHED, "accepted");
	mss = app.pcb->mss;
	TEST_ASSERT_EQ(app.pcb->cwnd, TCP_INIT_CWND_SEGS * mss, "initial window");
	TEST_ASSERT(app.pcb->srtt_us != 0 &&
		    app.pcb->pacing_rate >=
		    (uint64_t)TCP_INIT_CWND_SEGS * mss * US_PER_S / app.pcb->srtt_us,
		    "paced at the initial window per RTT or faster");
	TEST_ASSERT(app.pcb->next_send_us <= now + 2 * app.pcb->srtt_us,
		    "the first quantum books a fraction of an RTT");
	/* a few milliseconds at that rate */
	now += 500 * 1000;
	do {
		sys_check_timeouts();
		while (test_conn_pop_tx(&c, &info))
			if (info.len != 0)
				sent = RTE_MAX(sent, info.seq + info.len - base);
	} while (sent < 8 * mss && sys_now_us() < now);
	TEST_ASSERT_EQ(sent, 8 * mss, "the response left, paced");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

static void test_tcp_handshake_data_paced(void)
{
	handshake_data_paced("reno");
}

static void test_tcp_bbr_handshake_data_paced(void)
{
	handshake_data_paced("bbr");
}

/* A rate can change before the gap it booked has passed: one segment
   books a second at most, and a quantum is no more than that.  At 100 B/s
   three segments left at once and the fourth was due 44 s later. */
static void test_tcp_pacing_gap_bounded(void)
{
	static char buf[6 * 1460];
	struct test_tcp_info info;
	u32_t mss, n = 0;
	uint64_t start;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	tcp_nagle_disable(app.pcb);
	tcp_set_max_pacing_rate(app.pcb, 100);
	mss = app.pcb->mss;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, (u16_t)(6 * mss), TCP_WRITE_FLAG_COPY), ERR_OK,
		       "write");
	start = sys_now_us();
	tcp_output(app.pcb);
	while (test_conn_pop_tx(&c, &info))
		n++;
	TEST_ASSERT(n >= 1 && n <= 2, "a quantum of a second: two segments");
	TEST_ASSERT(app.pcb->next_send_us >= start + n * US_PER_S &&
		    app.pcb->next_send_us <= sys_now_us() + n * US_PER_S,
		    "a second for each");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* The time a segment books is not cut to whole microseconds: 11.58 us
   booked as 11 is 5% over the rate (a segment at 1 Gb/s), and below a
   microsecond nothing was booked at all.  The fraction is carried.  Here
   at a rate slow enough for the clock to stay out of it: five quanta, each
   from the same deadline ahead. */
static void test_tcp_pacing_carries_fraction(void)
{
	enum { RATE = 12345 };
	static char buf[16 * 1460];
	struct test_tcp_info info;
	uint64_t t, booked = 0;
	u32_t mss, n = 0;
	int i;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 0), "open");
	tcp_nagle_disable(app.pcb);
	tcp_set_max_pacing_rate(app.pcb, RATE);
	mss = app.pcb->mss;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, (u16_t)(16 * mss), TCP_WRITE_FLAG_COPY), ERR_OK,
		       "write");
	app.pcb->cwnd = 16 * mss;
	t = sys_now_us() + 50 * 1000;
	for (i = 0; i < 5; i++) {
		app.pcb->next_send_us = t;
		tcp_output(app.pcb);
		while (test_conn_pop_tx(&c, &info))
			n++;
		booked += app.pcb->next_send_us - t;
	}
	TEST_ASSERT(n >= 5 && n <= 16, "a quantum each time");
	TEST_ASSERT(n * ((uint64_t)mss * US_PER_S / RATE) < (uint64_t)n * mss * US_PER_S / RATE,
		    "fractions that add up to microseconds");
	TEST_ASSERT_EQ(booked, (uint64_t)n * mss * US_PER_S / RATE, "booked to the microsecond");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* While the pacer holds data back its timer stays as it was armed: the
   output calls in between (every ACK makes one) do not arm it again, for
   the same deadline. */
static void test_tcp_pace_timer_armed_once(void)
{
	static char buf[4 * 1460];
	struct test_tcp_info info;
	uint64_t expire;
	u32_t mss;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	tcp_nagle_disable(app.pcb);
	tcp_set_max_pacing_rate(app.pcb, 10000);
	mss = app.pcb->mss;
	app.pcb->cwnd = 20 * mss;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, (u16_t)(4 * mss), TCP_WRITE_FLAG_COPY), ERR_OK,
		       "write");
	tcp_output(app.pcb);
	test_netif_drop_tx(&tn);
	TEST_ASSERT(app.pcb->unsent != NULL && dpip_timer_pending(&app.pcb->pace_timer),
		    "the pacer holds the rest, its timer armed");
	expire = app.pcb->pace_timer.expire;
	spin_us(100);
	tcp_output(app.pcb);
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "still held");
	TEST_ASSERT(app.pcb->pace_timer.expire == expire, "the timer left alone");
	app.pcb->next_send_us += 50 * 1000;	/* as segments sent meanwhile would */
	tcp_output(app.pcb);
	TEST_ASSERT(app.pcb->pace_timer.expire > expire, "moved with the deadline");
	test_tcp_remove_all();
}

/* Data the pacer holds back does not hold back an ACK. */
static void test_tcp_ack_not_paced(void)
{
	static char buf[4 * 1460];
	struct test_tcp_info info;
	char in[100] = { 0 };
	u32_t mss, n = 0;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	tcp_nagle_disable(app.pcb);
	tcp_set_max_pacing_rate(app.pcb, 10000);
	mss = app.pcb->mss;
	app.pcb->cwnd = 20 * mss;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, (u16_t)(4 * mss), TCP_WRITE_FLAG_COPY), ERR_OK,
		       "write");
	tcp_output(app.pcb);
	while (test_conn_pop_tx(&c, &info))
		n++;
	TEST_ASSERT(n < 4 && app.pcb->unsent != NULL, "the pacer holds the rest");

	test_conn_send(&c, TCP_ACK | TCP_PSH, in, sizeof(in));
	test_conn_send(&c, TCP_ACK | TCP_PSH, in, sizeof(in));
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "ACK sent at once");
	TEST_ASSERT(info.len == 0 && info.ack == c.seq, "a pure ACK for both segments");
	test_tcp_remove_all();
}

/* Data Nagle holds back does not hold back an ACK, and a delayed ACK
   the pool had no mbuf for goes out on the next tick. */
static void test_tcp_ack_past_nagle(void)
{
	static char buf[1460];
	static struct rte_mbuf *hog[8192];
	struct test_tcp_info info;
	char in[100] = { 0 };
	unsigned n = 0;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, app.pcb->mss, TCP_WRITE_FLAG_COPY), ERR_OK,
		       "write");
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == app.pcb->mss, "a full segment");
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 10, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "Nagle holds 10 bytes");

	test_conn_send(&c, TCP_ACK | TCP_PSH, in, sizeof(in));
	test_conn_send(&c, TCP_ACK | TCP_PSH, in, sizeof(in));
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "ACK sent at once");
	TEST_ASSERT(info.len == 0 && info.ack == c.seq, "a pure ACK for both segments");
	TEST_ASSERT(app.pcb->unsent != NULL && app.pcb->unsent->len == 10, "still held");

	test_conn_send(&c, TCP_ACK | TCP_PSH, in, sizeof(in));
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "ACK delayed");
	while (n < RTE_DIM(hog) && (hog[n] = rte_pktmbuf_alloc(unit_pktmbuf_pool)) != NULL)
		n++;
	tcp_fasttmr();
	rte_pktmbuf_free_bulk(hog, n);
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "no mbuf, no ACK");
	tcp_fasttmr();
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "delayed ACK retried");
	TEST_ASSERT(info.len == 0 && info.ack == c.seq, "a pure ACK for the third");
	test_tcp_remove_all();
}

/* Nagle lets a full-sized segment go, and full is what tcp_write() can put
   in one: with timestamps, 12 bytes less than the MSS.  Measured against
   the MSS itself it went for a small one and waited for the ACK of the
   segment before it. */
static void test_tcp_nagle_full_segment_with_options(void)
{
	static const u8_t opts[] = { 2, 4, 0x05, 0xb4,		/* MSS 1460 */
				     1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0 };	/* TS */
	static char buf[1460];
	struct test_tcp_info info;
	u16_t full;

	TEST_ASSERT(accept_with_options(opts, sizeof(opts), 0), "open");
	TEST_ASSERT(app.pcb->flags & TF_TIMESTAMP, "timestamps");
	TEST_ASSERT(!tcp_nagle_disabled(app.pcb), "Nagle on");
	full = app.pcb->mss - 12;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 100, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == 100, "sent, unacknowledged");
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, full, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == full, "a full segment goes at once");
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, full - 1, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "a byte short of full waits");
	test_tcp_remove_all();
}

/* To a peer whose window never held two segments tcp_write() cuts at half
   the largest window seen, and that is what Nagle takes for full: measured
   against the MSS every segment was a small one, and each waited for the
   ACK of the one before. */
static void test_tcp_nagle_small_window(void)
{
	static char buf[536];
	struct test_tcp_info info;
	struct tcp_pcb *lpcb;

	test_conn_reset(&c);
	c.wnd = 1000;
	lpcb = tcp_new();
	tcp_bind(lpcb, IP_ANY_TYPE, c.local_port);
	tcp_listen(lpcb);
	tcp_arg(lpcb, &app);
	tcp_accept(lpcb, test_app_accept);
	c.seq = 1000;
	c.ack = 0;
	test_conn_send(&c, TCP_SYN, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN|ACK");
	c.seq++;
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(app.pcb != NULL && app.pcb->mss > 500, "open, the default MSS");
	TEST_ASSERT(!tcp_nagle_disabled(app.pcb), "Nagle on");
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 100, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == 100, "sent, unacknowledged");
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 500, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == 500,
		    "half the window is a full segment: it goes at once");
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 399, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "a smaller one waits");
	test_tcp_remove_all();
}

/* BBR over a 20 ms path: pacing from the first ACK, the window growing
   in STARTUP, and a loss that does not halve it -- packet conservation
   for the round, the window from before afterwards. */
static void test_tcp_bbr(void)
{
	static char buf[120 * 1460];
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	u32_t base, mss, iw, acked, sent, cwnd;
	int round;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 20 * 1000), "open");
	TEST_ASSERT_EQ(tcp_set_congestion_control(app.pcb, "bbr"), ERR_OK, "bbr");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	base = c.ack;
	iw = app.pcb->cwnd;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 120 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	/* three rounds, each acknowledged whole after 20 ms */
	acked = 0;
	for (round = 0; round < 3; round++) {
		uint64_t end = sys_now_us() + 20 * 1000;

		sent = acked;
		do {	/* what the window lets out, as the pacer releases it */
			sys_check_timeouts();
			while (test_conn_pop_tx(&c, &info))
				sent = RTE_MAX(sent, info.seq + info.len - base);
		} while (sys_now_us() < end);
		c.ack = base + sent;
		test_conn_send(&c, TCP_ACK, NULL, 0);
		acked = sent;
		TEST_ASSERT(app.pcb->pacing_rate > 0, "paced");
	}
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(strcmp(ti.cc, "bbr"), 0, "reported");
	TEST_ASSERT(ti.cwnd >= 3 * iw, "STARTUP grows the window");
	TEST_ASSERT(ti.pacing_rate > 0, "pacing rate reported");

	/* a loss: the first segment of what is out goes missing */
	test_netif_drop_tx(&tn);
	cwnd = app.pcb->cwnd;
	TEST_ASSERT(app.pcb->unacked != NULL, "a flight out");
	{
		u32_t hole = rte_be_to_cpu_32(app.pcb->unacked->tcphdr->sent_seq);
		u32_t nxt = app.pcb->snd_nxt;

		c.ack = hole;
		spin_us(20 * 1000);
		{	/* the pacer releases the window */
			uint64_t end = sys_now_us() + 20 * 1000;

			while (sys_now_us() < end)
				sys_check_timeouts();
			test_netif_drop_tx(&tn);
			nxt = app.pcb->snd_nxt;
		}
		TEST_ASSERT(nxt - hole >= 4 * mss, "four or more out");
		send_sack(hole + mss, nxt);
		TEST_ASSERT(app.pcb->flags & TF_INFR, "recovery");
		TEST_ASSERT(app.pcb->cwnd >= cwnd / 2, "not halved by the loss");
		c.ack = nxt;
		test_conn_send(&c, TCP_ACK, NULL, 0);
		TEST_ASSERT(!(app.pcb->flags & TF_INFR), "recovered");
		TEST_ASSERT(app.pcb->cwnd >= cwnd, "the window from before");
	}
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* BBR keeps its window through a loss a tail loss probe repaired (a
   one-step reduction: Linux's CWR) and gets it back when an RTO episode
   ends -- not a window rebuilt from the few segments of the last ACK. */
static void test_tcp_bbr_window_back(void)
{
	static char buf[8 * 1460];
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	u32_t base, mss, cwnd;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 0), "open");
	TEST_ASSERT_EQ(tcp_set_congestion_control(app.pcb, "bbr"), ERR_OK, "bbr");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	base = c.ack;

	/* eight out, the last two unacknowledged: the probe resends the last */
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 8 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	TEST_ASSERT_EQ(test_conn_drain_tx(&c, NULL), 8, "flight");
	c.ack = base + 6 * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	cwnd = app.pcb->cwnd;
	TEST_ASSERT(run_timers_until_tx(&info, 100 * 1000), "probe sent");
	TEST_ASSERT_EQ(info.seq, base + 7 * mss, "the last segment probes");
	/* new data after it, and an ACK past both: the probe repaired a loss */
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.seq == base + 8 * mss, "sent");
	c.ack = base + 9 * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.tlps, 1, "one probe");
	TEST_ASSERT(app.pcb->cwnd >= cwnd, "the window kept");

	/* an RTO resends one segment; the ACK for all ends the episode */
	cwnd = app.pcb->cwnd;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 3 * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	TEST_ASSERT_EQ(test_conn_drain_tx(&c, NULL), 3, "flight");
	TEST_ASSERT(rto_fires(&info) && info.seq == base + 9 * mss, "RTO");
	TEST_ASSERT_EQ(app.pcb->cwnd, mss, "one segment");
	c.ack = base + 12 * mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(!(app.pcb->flags & TF_RTO), "RTO episode over");
	TEST_ASSERT(app.pcb->cwnd >= cwnd, "the window from before");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* BBR's bandwidth outlives rounds that had little to send: a bulk transfer
   through a bottleneck of 20 segments per 2 ms fills the pipe, then twelve
   100-byte exchanges, a round each.  Their samples are application-limited
   and below the model: it stays, and the next bulk transfer is paced by it
   -- not by the 50 KB/s of the exchanges, once ten rounds had emptied the
   filter. */
static void test_tcp_bbr_keeps_bw_app_limited(void)
{
	enum { NSEG = 170 };
	static char buf[NSEG * 1460];
	struct test_tcp_info info;
	u32_t base, mss, sent = 0, acked = 0;
	uint64_t rate;
	int i;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 1000), "open");
	TEST_ASSERT_EQ(tcp_set_congestion_control(app.pcb, "bbr"), ERR_OK, "bbr");
	tcp_nagle_disable(app.pcb);
	mss = app.pcb->mss;
	base = c.ack;
	c.wnd = (u16_t)(20 * mss);	/* the bottleneck */
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, NSEG * mss, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	tcp_output(app.pcb);
	for (i = 0; i < 100 && acked < NSEG * mss; i++) {
		uint64_t end = sys_now_us() + 2000;

		do {
			sys_check_timeouts();
			while (test_conn_pop_tx(&c, &info))
				sent = RTE_MAX(sent, info.seq + info.len - base);
		} while (sys_now_us() < end);
		c.ack = base + sent;
		test_conn_send(&c, TCP_ACK, NULL, 0);
		acked = sent;
	}
	TEST_ASSERT_EQ(acked, NSEG * mss, "bulk delivered");
	rate = app.pcb->pacing_rate;
	TEST_ASSERT(rate > 0, "paced");

	for (i = 0; i < 12; i++) {
		TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 100, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
		tcp_output(app.pcb);
		TEST_ASSERT(test_conn_pop_tx(&c, &info) || run_timers_until_tx(&info, 500 * 1000),
			    "sent");
		spin_us(2000);
		c.ack = info.seq + info.len;
		test_conn_send(&c, TCP_ACK, NULL, 0);
	}
	/* the gain of the cycle's phase may differ: 3/4 against 5/4 at worst */
	TEST_ASSERT(app.pcb->pacing_rate >= rate / 2, "the bulk transfer's bandwidth kept");
	c.wnd = 65535;
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* A congestion control of the application's: registered, chosen on a
   listener, used by the connection accepted there. */
static u32_t fixed_ssthresh(struct tcp_pcb *pcb)
{
	return 3 * pcb->mss;
}

static void fixed_cong_avoid(struct tcp_pcb *pcb, const struct tcp_cc_ack *ack)
{
	u32_t *calls = tcp_cc_priv(pcb);

	(void)ack;
	(*calls)++;
}

static unsigned fixed_recovery_ends;

static void fixed_event(struct tcp_pcb *pcb, enum tcp_cc_event ev)
{
	(void)pcb;
	fixed_recovery_ends += ev == TCP_CC_EVENT_RECOVERY_END;
}

static const struct tcp_cc_ops fixed_cc = {
	.name = "test-fixed",
	.cong_avoid = fixed_cong_avoid,
	.ssthresh = fixed_ssthresh,
	.event = fixed_event,
};

static void test_tcp_cc_select(void)
{
	static const struct tcp_cc_ops nameless = { .cong_avoid = fixed_cong_avoid,
						    .ssthresh = fixed_ssthresh };
	struct tcp_conn_info ti;
	struct tcp_pcb *pcb = tcp_new();

	TEST_ASSERT_EQ(strcmp(tcp_get_congestion_control(pcb), "cubic"), 0, "default");
	TEST_ASSERT_EQ(tcp_set_congestion_control(pcb, "vegas"), ERR_VAL, "unknown");
	TEST_ASSERT_EQ(strcmp(tcp_get_congestion_control(pcb), "cubic"), 0, "unchanged");
	TEST_ASSERT_EQ(tcp_set_congestion_control(pcb, "reno"), ERR_OK, "reno");
	TEST_ASSERT_EQ(strcmp(tcp_get_congestion_control(pcb), "reno"), 0, "reno set");
	tcp_close(pcb);

	tcp_cc_register(&fixed_cc);	/* ERR_VAL on the IPv6 run */
	TEST_ASSERT_EQ(tcp_cc_register(&fixed_cc), ERR_VAL, "name taken");
	TEST_ASSERT_EQ(tcp_cc_register(&nameless), ERR_VAL, "no name");

	/* chosen on a listener: what it accepts uses it, not the default */
	test_conn_reset(&c);
	pcb = tcp_new();
	tcp_bind(pcb, IP_ANY_TYPE, c.local_port);
	tcp_listen(pcb);
	TEST_ASSERT_EQ(tcp_set_congestion_control(pcb, "test-fixed"), ERR_OK, "on the listener");
	tcp_arg(pcb, &app);
	tcp_accept(pcb, test_app_accept);
	TEST_ASSERT(test_conn_accept(&c, pcb), "open");
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(strcmp(ti.cc, "test-fixed"), 0, "inherited from the listener");
	{
		static char buf[100];
		struct test_tcp_info info;
		u32_t calls = *(u32_t *)tcp_cc_priv(app.pcb);

		tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
		tcp_output(app.pcb);
		TEST_ASSERT(test_conn_pop_tx(&c, &info), "sent");
		c.ack = info.seq + info.len;
		test_conn_send(&c, TCP_ACK, NULL, 0);
		TEST_ASSERT_EQ(*(u32_t *)tcp_cc_priv(app.pcb), calls + 1, "its cong_avoid ran");
	}
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

static void test_tcp_active_open(void)
{
	static const u8_t opts[] = { 1, 3, 3, 14,		/* NOP WS 14 */
				     1, 1, 4, 2,		/* NOP NOP SACK_PERM */
				     1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0 };	/* TS */
	struct tcp_pcb *pcb;
	struct test_tcp_info info;

	test_conn_reset(&c);
	pcb = tcp_new();
	test_app_attach(&app, pcb);
	tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT);
	TEST_ASSERT_EQ(tcp_connect(pcb, &c.peer_ip, PEER_PORT, app_connected), ERR_OK, "connect");
	TEST_ASSERT_EQ(pcb->state, SYN_SENT, "SYN_SENT");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_SYN, "SYN sent");

	/* SYN-ACK with a wrong ack number is answered with RST and ignored,
	   its options too */
	c.seq = 7000;
	c.ack = info.seq + 10;
	send_with_options(TCP_SYN | TCP_ACK, opts, sizeof(opts));
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && (info.flags & TCP_RST), "RST for bad SYN-ACK");
	TEST_ASSERT_EQ(pcb->state, SYN_SENT, "still SYN_SENT");
	TEST_ASSERT_EQ(app.connected, 0, "not connected");
	test_netif_drop_tx(&tn);

	c.ack = pcb->snd_nxt;
	test_conn_send(&c, TCP_SYN | TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(pcb->state, ESTABLISHED, "ESTABLISHED");
	TEST_ASSERT_EQ(app.connected, 1, "connected callback");
	TEST_ASSERT_EQ(pcb->flags & (TF_WND_SCALE | TF_SACK | TF_TIMESTAMP), 0,
		       "no options from the rejected SYN-ACK");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_ACK && info.ack == c.seq,
		    "handshake ACK");
	test_tcp_remove_all();
}

/* As Linux's send() on a connecting socket, no data in SYN-SENT: it would
   be segmented before the SYN-ACK settles the MSS and timestamps.  From
   the connected callback it leaves with both (RFC 7323 3.2). */
static err_t write_on_connect(void *arg, struct tcp_pcb *pcb, err_t err)
{
	static const char buf[300];

	tcp_write(pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
	return app_connected(arg, pcb, err);
}

static void test_tcp_syn_sent_refuses_data(void)
{
	static const u8_t opts[] = { 2, 4, 0, 200,		/* MSS 200 */
				     1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0 };	/* TS */
	struct tcp_pcb *pcb;
	struct test_tcp_info info;
	struct rte_mbuf *m;
	u32_t iss, bytes = 0;

	test_conn_reset(&c);
	pcb = tcp_new();
	test_app_attach(&app, pcb);
	tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT);
	tcp_nagle_disable(pcb);
	TEST_ASSERT_EQ(tcp_connect(pcb, &c.peer_ip, PEER_PORT, write_on_connect), ERR_OK, "connect");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_SYN, "SYN sent");
	iss = info.seq;
	TEST_ASSERT_EQ(tcp_write(pcb, "x", 1, TCP_WRITE_FLAG_COPY), ERR_CONN, "refused");

	c.seq = 7000;
	c.ack = iss + 1;
	send_with_options(TCP_SYN | TCP_ACK, opts, sizeof(opts));
	TEST_ASSERT_EQ(pcb->state, ESTABLISHED, "ESTABLISHED");
	TEST_ASSERT_EQ(app.connected, 1, "connected callback");
	while ((m = test_netif_pop_tx(&tn)) != NULL) {
		int ts = captured_opt(m, 8) != NULL;

		test_tcp_decode(m, &info);
		rte_pktmbuf_free(m);
		TEST_ASSERT(ts, "TSopt");
		TEST_ASSERT(info.len <= 200 - 12, "within the MSS");
		TEST_ASSERT_EQ(info.seq, iss + 1 + bytes, "in order after the SYN");
		bytes += info.len;
	}
	TEST_ASSERT_EQ(bytes, 300, "the callback's write");
	test_tcp_remove_all();
}

/* RFC 9293 3.10.7.3: in SYN-SENT only a RST with ACK acking the SYN counts */
static void test_tcp_syn_sent_rst(void)
{
	struct tcp_pcb *pcb;
	struct test_tcp_info info;

	test_conn_reset(&c);
	pcb = tcp_new();
	test_app_attach(&app, pcb);
	tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT);
	TEST_ASSERT_EQ(tcp_connect(pcb, &c.peer_ip, PEER_PORT, app_connected), ERR_OK, "connect");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_SYN, "SYN sent");

	c.seq = 7000;
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_RST, NULL, 0);
	TEST_ASSERT_EQ(app.err_calls, 0, "RST without ACK ignored");
	TEST_ASSERT_EQ(pcb->state, SYN_SENT, "still SYN_SENT");
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "no answer");

	test_conn_send(&c, TCP_RST | TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.err_calls, 1, "error callback on RST|ACK");
	TEST_ASSERT_EQ(app.last_err, ERR_RST, "ERR_RST");
	TEST_ASSERT(TAILQ_EMPTY(&tcp_active_pcbs), "pcb freed");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* An ACK of what we never sent, in SYN-SENT: a RST (RFC 9293 3.10.7.3),
   and the SYN again at once in case the peer held an old connection.
   That is no timeout and spends no retry: six such segments, which need
   only the 4-tuple, ended the connect within a tick, and two cut the
   initial window to one segment. */
static void test_tcp_syn_sent_bad_acks(void)
{
	struct tcp_pcb *pcb;
	struct test_tcp_info info;
	int i, rsts = 0, syns = 0;
	u32_t iss;

	test_conn_reset(&c);
	pcb = tcp_new();
	test_app_attach(&app, pcb);
	tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT);
	TEST_ASSERT_EQ(tcp_connect(pcb, &c.peer_ip, PEER_PORT, app_connected), ERR_OK, "connect");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_SYN, "SYN sent");
	iss = info.seq;

	c.seq = 7000;
	for (i = 0; i < TCP_SYNMAXRTX; i++) {
		test_conn_send_raw(&c, c.seq, iss + 100, TCP_ACK, c.wnd, NULL, 0);
		while (test_conn_pop_tx(&c, &info)) {
			rsts += info.flags == TCP_RST && info.seq == iss + 100;
			syns += info.flags == TCP_SYN && info.seq == iss;
		}
	}
	tcp_slowtmr();
	TEST_ASSERT_EQ(app.err_calls, 0, "the connect goes on");
	TEST_ASSERT_EQ(pcb->state, SYN_SENT, "still SYN_SENT");
	TEST_ASSERT_EQ(pcb->nrtx, 0, "no retry spent");
	TEST_ASSERT(!(pcb->flags & TF_RTO), "no timeout");
	TEST_ASSERT_EQ(rsts, TCP_SYNMAXRTX, "a RST for each");
	TEST_ASSERT_EQ(syns, 1, "the SYN again, once");

	for (i = 0; i < 20 && !test_conn_pop_tx(&c, &info); i++)
		tcp_slowtmr();
	TEST_ASSERT(info.flags == TCP_SYN && pcb->nrtx == 1, "the SYN's timeout");
	test_conn_send_raw(&c, c.seq, iss + 100, TCP_ACK, c.wnd, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_RST, "RST");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_SYN, "once more after a timeout");
	TEST_ASSERT_EQ(pcb->nrtx, 1, "only the timeout counted");

	c.ack = iss + 1;
	test_conn_send(&c, TCP_SYN | TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(pcb->state, ESTABLISHED, "ESTABLISHED");
	TEST_ASSERT_EQ(app.connected, 1, "connected callback");
	TEST_ASSERT_EQ(pcb->cwnd, TCP_INIT_CWND_SEGS * pcb->mss, "the whole initial window");
	test_tcp_remove_all();
}

static void test_tcp_syn_rcvd_bad_ack_gets_rst(void)
{
	struct tcp_pcb *lpcb, *apcb;
	struct test_tcp_info info;

	test_conn_reset(&c);
	lpcb = tcp_new();
	tcp_bind(lpcb, IP_ANY_TYPE, LOCAL_PORT);
	tcp_listen(lpcb);
	c.seq = 1000;
	c.ack = 0;
	test_conn_send(&c, TCP_SYN, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "SYN-ACK");
	apcb = TAILQ_FIRST(&tcp_active_pcbs);
	TEST_ASSERT(apcb != NULL && apcb->state == SYN_RCVD, "SYN_RCVD");

	test_conn_send_raw(&c, c.seq, info.seq + 1111, TCP_ACK, c.wnd, NULL, 0);
	{
		u32_t bad = info.seq + 1111;

		TEST_ASSERT(test_conn_pop_tx(&c, &info), "reply sent");
		TEST_ASSERT_EQ(info.flags, TCP_RST, "bare RST for bad ACK");
		TEST_ASSERT_EQ(info.seq, bad, "sequence taken from the bad ACK");
	}
	TEST_ASSERT_EQ(apcb->state, SYN_RCVD, "connection kept");
	TEST_ASSERT_EQ(app.accepted, 0, "not accepted");
	test_tcp_remove_all();
}

/* ---- data ------------------------------------------------------------ */

static void test_tcp_receive_in_order(void)
{
	struct test_tcp_info info;
	char a[100], b[100];

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	memset(a, 'a', sizeof(a));
	memset(b, 'b', sizeof(b));
	test_netif_drop_tx(&tn);

	test_conn_send(&c, TCP_ACK | TCP_PSH, a, sizeof(a));
	TEST_ASSERT_EQ(app.recv_bytes, 100, "first segment delivered");
	test_conn_send(&c, TCP_ACK | TCP_PSH, b, sizeof(b));
	TEST_ASSERT_EQ(app.recv_bytes, 200, "second segment delivered");
	TEST_ASSERT(app.recv_buf[0] == 'a' && app.recv_buf[199] == 'b', "data order");

	/* the second in-order segment forces an immediate ACK */
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "ACK sent");
	TEST_ASSERT_EQ(info.ack, c.seq, "ACK covers both segments");
	TEST_ASSERT_EQ(info.flags & TCP_ACK, TCP_ACK, "ACK flag");

	/* an old duplicate is ACKed, not delivered */
	test_conn_send_raw(&c, 1001, c.ack, TCP_ACK, c.wnd, a, sizeof(a));
	TEST_ASSERT_EQ(app.recv_bytes, 200, "duplicate not delivered");
	test_tcp_remove_all();
}

static void test_tcp_receive_out_of_order(void)
{
	struct test_tcp_info info, last = { 0 };
	char a[100], b[100];
	u32_t first;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	memset(a, 'a', sizeof(a));
	memset(b, 'b', sizeof(b));
	test_netif_drop_tx(&tn);
	first = c.seq;

	/* second segment first: queued, dup ACK for the gap */
	test_conn_send_raw(&c, first + 100, c.ack, TCP_ACK | TCP_PSH, c.wnd, b, sizeof(b));
	TEST_ASSERT_EQ(app.recv_bytes, 0, "nothing delivered yet");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.ack == first, "dup ACK points at the gap");

	test_conn_send_raw(&c, first, c.ack, TCP_ACK | TCP_PSH, c.wnd, a, sizeof(a));
	c.seq = first + 200;
	TEST_ASSERT_EQ(app.recv_bytes, 200, "both delivered after gap filled");
	TEST_ASSERT(app.recv_buf[0] == 'a' && app.recv_buf[150] == 'b', "in order");
	tcp_fasttmr();		/* flush a delayed ACK, if any */
	while (test_conn_pop_tx(&c, &info))
		last = info;
	TEST_ASSERT_EQ(last.ack, first + 200, "ACK covers everything");
	TEST_ASSERT_EQ(app.pcb->rcv_nxt, first + 200, "rcv_nxt advanced");
	test_tcp_remove_all();
}

/* A segment that fills a gap, or part of one, is acknowledged at once
   (RFC 5681 4.2): the sender's recovery ends on that ACK, which waited
   for the delayed-ACK timer unless SACK blocks remained to report. */
static void test_tcp_gap_fill_acked_at_once(void)
{
	static const u8_t no_sack[] = { 2, 4, 0x05, 0xb4 };
	struct test_tcp_info info;
	char data[100] = { 0 };
	u32_t first;
	int sack;

	for (sack = 0; sack <= 1; sack++) {
		TEST_ASSERT(accept_with_options(sack ? sack_perm : no_sack,
						sack ? sizeof(sack_perm) : sizeof(no_sack), 0), "open");
		app.hold = 1;
		first = c.seq;
		test_conn_send_raw(&c, first + 200, c.ack, TCP_ACK, c.wnd, data, sizeof(data));
		test_netif_drop_tx(&tn);
		test_conn_send_raw(&c, first, c.ack, TCP_ACK, c.wnd, data, sizeof(data));
		TEST_ASSERT(test_conn_pop_tx(&c, &info), "part of the gap: an ACK at once");
		TEST_ASSERT_EQ(info.ack, first + 100, "up to the rest of it");
		test_conn_send_raw(&c, first + 100, c.ack, TCP_ACK, c.wnd, data, sizeof(data));
		TEST_ASSERT(test_conn_pop_tx(&c, &info), "the rest: an ACK at once");
		TEST_ASSERT_EQ(info.ack, first + 300, "for everything");
		TEST_ASSERT(!test_conn_pop_tx(&c, &info), "one ACK");
		test_tcp_remove_all();
	}
}

/* In-order data running into the queue frees what it covers and is cut
   where the next queued segment starts; that one's FIN then ends it. */
static void test_tcp_in_order_overlaps_queue(void)
{
	char data[350];
	u32_t first, i;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	app.hold = 1;
	first = c.seq;
	for (i = 0; i < sizeof(data); i++)
		data[i] = (char)i;

	test_conn_send_raw(&c, first + 100, c.ack, TCP_ACK, c.wnd, data + 100, 100);
	test_conn_send_raw(&c, first + 250, c.ack, TCP_ACK | TCP_FIN, c.wnd, data + 250, 100);
	test_conn_send_raw(&c, first, c.ack, TCP_ACK, c.wnd, data, 300);
	TEST_ASSERT_EQ(app.recv_bytes, sizeof(data), "everything delivered");
	TEST_ASSERT(memcmp(app.recv_buf, data, sizeof(data)) == 0, "in order");
	TEST_ASSERT_EQ(app.pcb->rcv_nxt, first + sizeof(data) + 1, "FIN taken");
	TEST_ASSERT_EQ(app.pcb->state, CLOSE_WAIT, "state");
	TEST_ASSERT(app.pcb->ooseq == NULL, "queue empty");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* An out-of-order segment running past the window is cut at its right
   edge when queued, also when appended behind others: once the gap fills
   (the application not reading), exactly the window has been taken. */
static void test_tcp_out_of_order_past_window(void)
{
	static char data[1000];
	const struct tcp_seg *seg;
	u32_t first, wnd, off;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	app.hold = 1;
	first = c.seq;
	wnd = app.pcb->rcv_wnd;

	/* 100 bytes lower, then the last 500 bytes of the window plus 500 beyond it */
	test_conn_send_raw(&c, first + wnd - 700, c.ack, TCP_ACK, c.wnd, data, 100);
	test_conn_send_raw(&c, first + wnd - 500, c.ack, TCP_ACK, c.wnd, data, 1000);
	for (seg = app.pcb->ooseq; seg->next != NULL; seg = seg->next)
		;
	TEST_ASSERT_EQ(seg->len, 500, "appended segment cut at the window");
	for (off = 0; off < wnd - 500; off += sizeof(data)) {
		u16_t n = (u16_t)RTE_MIN(sizeof(data), wnd - 500 - off);

		test_conn_send_raw(&c, first + off, c.ack, TCP_ACK, c.wnd, data, n);
	}
	TEST_ASSERT_EQ(app.pcb->rcv_nxt, first + wnd, "window filled, nothing more");
	TEST_ASSERT_EQ(app.pcb->rcv_wnd, 0, "window closed");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* A queued FIN passes to a segment covering it only if both end together:
   one running past it, cut at the window's edge, would put the FIN beyond
   the window.  Offsets count back from the right edge, 100 bytes open. */
static void test_tcp_covered_fin(void)
{
	static const struct {
		struct { u32_t back; u16_t len; u8_t flags; } seg[3];
		u32_t rcv_nxt_back;
		int fin;
	} cases[] = {
		{ { { 90, 5, TCP_FIN }, { 100, 200, 0 } }, 0, 0 },
		{ { { 90, 5, TCP_FIN }, { 95, 200, 0 }, { 100, 5, 0 } }, 0, 0 },
		{ { { 90, 5, TCP_FIN }, { 100, 15, 0 } }, 84, 1 },
		{ { { 90, 5, TCP_FIN }, { 95, 10, 0 }, { 100, 5, 0 } }, 84, 1 },
	};
	static char data[1000];
	u32_t wnd, end, off, i, j;

	for (i = 0; i < RTE_DIM(cases); i++) {
		TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
		test_netif_drop_tx(&tn);
		app.hold = 1;
		wnd = app.pcb->rcv_wnd;
		end = c.seq + wnd;
		for (off = 0; off < wnd - 100; off += sizeof(data)) {
			u16_t n = (u16_t)RTE_MIN(sizeof(data), wnd - 100 - off);

			test_conn_send_raw(&c, c.seq + off, c.ack, TCP_ACK, c.wnd, data, n);
		}
		for (j = 0; j < 3 && cases[i].seg[j].len; j++)
			test_conn_send_raw(&c, end - cases[i].seg[j].back, c.ack,
					   TCP_ACK | cases[i].seg[j].flags, c.wnd, data,
					   cases[i].seg[j].len);
		TEST_ASSERT_EQ(app.pcb->rcv_nxt, end - cases[i].rcv_nxt_back, "rcv_nxt");
		TEST_ASSERT_EQ(app.closed, cases[i].fin, "FIN delivered");
		TEST_ASSERT_EQ(app.pcb->state, cases[i].fin ? CLOSE_WAIT : ESTABLISHED, "state");
	}
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* One-byte segments with holes between them, out of order: each would
   pin an mbuf; a connection holds at most TCP_OOSEQ_MAX_MBUFS of them. */
static void test_tcp_out_of_order_limit(void)
{
	const struct tcp_seg *seg;
	unsigned held = 0;
	u32_t first, i;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	first = c.seq;
	for (i = 1; i <= TCP_OOSEQ_MAX_MBUFS + 50; i++)
		test_conn_send_raw(&c, first + 2 * i, c.ack, TCP_ACK, c.wnd, "o", 1);
	for (seg = app.pcb->ooseq; seg != NULL; seg = seg->next)
		held += seg->p->nb_segs;
	TEST_ASSERT_EQ(held, TCP_OOSEQ_MAX_MBUFS, "out-of-order data capped");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

static unsigned ooseq_walk(const struct tcp_pcb *pcb)
{
	const struct tcp_seg *seg;
	unsigned held = 0;

	for (seg = pcb->ooseq; seg != NULL; seg = seg->next)
		held += seg->p->nb_segs;
	return held;
}

/* len bytes of pattern from the peer at offset off of the stream that
   began at first: in one mbuf, or in three holding 100 bytes, 200 and the
   rest */
static void send_pattern(u32_t first, u32_t off, u16_t len, u8_t flags, int chain)
{
	u16_t hlen = (IP_IS_V6(&c.peer_ip) ? IP6_HLEN : IP_HLEN) + TCP_HLEN;
	static u8_t data[2000];
	struct rte_mbuf *p;
	u32_t i;

	for (i = 0; i < len; i++)
		data[i] = (u8_t)((off + i) * 7);
	p = test_tcp_segment(&c.peer_ip, c.peer_port, c.local_ip, c.local_port,
			     first + off, c.ack, TCP_ACK | flags, c.wnd, data, len);
	test_ip_input(&tn, chain ? split_chain(p, hlen + 100, hlen + 300) : p);
}

/* The mbufs held out of order are counted, not walked for each segment:
   the count follows segments queued in front, between and behind others,
   cut where they overlap (mbufs past the cut go), replaced, covered by a
   FIN or by in-order data, delivered, and timed out. */
static void test_tcp_out_of_order_count(void)
{
	static const struct {
		u32_t off;
		u16_t len;
		u8_t flags;
		int chain;
		unsigned held;
	} segs[] = {
		{ 1000, 600, 0, 1, 3 },		/* the first */
		{ 3000, 100, 0, 0, 4 },		/* behind */
		{ 2000, 100, 0, 0, 5 },		/* between */
		{ 900, 600, 0, 1, 6 },		/* in front, cut to 100 bytes: one mbuf of three */
		{ 1300, 400, 0, 0, 6 },		/* cuts the one before to 300 bytes: two of three */
		{ 2000, 1200, 0, 0, 5 },	/* replaces one and covers another */
		{ 3500, 600, 0, 1, 8 },		/* behind */
		{ 1700, 100, TCP_FIN, 0, 5 },	/* a FIN: what lies behind goes */
		{ 800, 250, 0, 0, 0 },		/* in order: covers one, cut at the next, the rest delivered */
	};
	struct tcp_pcb *pcb;
	u32_t first, i;
	int ticks;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	pcb = app.pcb;
	first = c.seq;

	send_pattern(first, 1000, 600, 0, 1);
	TEST_ASSERT_EQ(pcb->ooseq_mbufs, 3, "a chain queued");
	for (ticks = 0; ticks < 100 && pcb->ooseq != NULL; ticks++)
		tcp_slowtmr();
	TEST_ASSERT(pcb->ooseq == NULL, "timed out");
	TEST_ASSERT_EQ(pcb->ooseq_mbufs, 0, "none held");

	for (i = 0; i < RTE_DIM(segs); i++) {
		if (i == RTE_DIM(segs) - 1) {
			send_pattern(first, 0, 800, 0, 0);
			TEST_ASSERT_EQ(app.recv_bytes, 800, "in order, short of the queue");
		}
		send_pattern(first, segs[i].off, segs[i].len, segs[i].flags, segs[i].chain);
		TEST_ASSERT_EQ(pcb->ooseq_mbufs, ooseq_walk(pcb), "count and queue agree");
		TEST_ASSERT_EQ(pcb->ooseq_mbufs, segs[i].held, "mbufs held");
	}
	TEST_ASSERT(pcb->ooseq == NULL, "the queue delivered");
	TEST_ASSERT_EQ(app.recv_bytes, 1800, "up to the FIN");
	TEST_ASSERT_EQ(app.closed, 1, "FIN delivered");
	for (i = 0; i < 1800; i++)
		if (app.recv_buf[i] != (u8_t)(i * 7))
			break;
	TEST_ASSERT_EQ(i, 1800, "every byte in its place");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* None is held while the pool runs short of mbufs. */
static void test_tcp_out_of_order_pool_short(void)
{
	static struct rte_mbuf *taken[8192];
	uint64_t memerr = dpip_stats.tcp.memerr;
	unsigned n = 0;
	u32_t first;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	first = c.seq;
	while (rte_mempool_avail_count(unit_pktmbuf_pool) >= unit_pktmbuf_pool->size / 8)
		taken[n++] = rte_pktmbuf_alloc(unit_pktmbuf_pool);
	pbuf_pool_short_reset();	/* the stack samples the pool's state */
	send_pattern(first, 1000, 100, 0, 0);
	rte_pktmbuf_free_bulk(taken, n);
	pbuf_pool_short_reset();
	TEST_ASSERT(app.pcb->ooseq == NULL, "not held");
	TEST_ASSERT_EQ(dpip_stats.tcp.memerr, memerr + 1, "counted");
	send_pattern(first, 1000, 100, 0, 0);
	TEST_ASSERT_EQ(app.pcb->ooseq_mbufs, 1, "held with the pool back");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* Out-of-order data dropped for want of a control block is not SACKed:
   the peer would take it as delivered. */
static void test_tcp_out_of_order_alloc_failure(void)
{
	static char data[500];
	u32_t first;

	TEST_ASSERT(accept_with_options(sack_perm, sizeof(sack_perm), 0), "open");
	first = c.seq;
	unit_alloc_limit = unit_alloc_outstanding;
	test_conn_send_raw(&c, first + 1000, c.ack, TCP_ACK, c.wnd, data, sizeof(data));
	unit_alloc_limit = 0;
	TEST_ASSERT(app.pcb->ooseq == NULL, "not queued");
	TEST_ASSERT(!DPIP_TCP_SACK_VALID(app.pcb, 0), "not SACKed");

	test_conn_send_raw(&c, first + 3000, c.ack, TCP_ACK, c.wnd, data, sizeof(data));
	unit_alloc_limit = unit_alloc_outstanding;
	test_conn_send_raw(&c, first + 1000, c.ack, TCP_ACK, c.wnd, data, sizeof(data));
	unit_alloc_limit = 0;
	TEST_ASSERT_EQ(app.pcb->ooseq->tcphdr->sent_seq, first + 3000, "not queued in front");
	TEST_ASSERT_EQ(app.pcb->rcv_sacks[0].left, first + 3000, "SACK starts at what is held");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

static void test_tcp_send_and_ack(void)
{
	char buf[1200];
	u32_t bytes = 0;
	int segs;
	unsigned before;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	before = harness_mbufs_in_use();
	memset(buf, 'x', sizeof(buf));

	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	TEST_ASSERT_EQ(tcp_output(app.pcb), ERR_OK, "output");
	segs = test_conn_drain_tx(&c, &bytes);
	TEST_ASSERT(segs >= 1, "data transmitted");
	TEST_ASSERT(bytes <= sizeof(buf), "no more than written");
	TEST_ASSERT(app.pcb->unacked != NULL, "segments unacked");

	/* peer acks everything sent so far; sent callback reports it */
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, bytes, "sent callback bytes");
	if (bytes < sizeof(buf)) {
		tcp_output(app.pcb);
		test_conn_drain_tx(&c, &bytes);
		test_conn_send(&c, TCP_ACK, NULL, 0);
	}
	TEST_ASSERT_EQ(app.sent_bytes, sizeof(buf), "all bytes acked");
	TEST_ASSERT(app.pcb->unacked == NULL && app.pcb->unsent == NULL, "queues empty");
	TEST_ASSERT_EQ(app.pcb->snd_queuelen, 0, "snd_queuelen 0");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "send path leaks no mbufs");
	{
		struct tcp_conn_info ti;

		tcp_get_info(app.pcb, &ti);
		TEST_ASSERT(ti.srtt_us > 0 && ti.min_rtt_us > 0, "RTT measured");
		TEST_ASSERT(ti.min_rtt_us <= ti.srtt_us, "min_rtt at most srtt");
		TEST_ASSERT(ti.rto_ms >= TCP_RTO_MIN_MS, "RTO no less than the minimum");
		TEST_ASSERT_EQ(ti.bytes_sent, sizeof(buf), "bytes sent");
		TEST_ASSERT_EQ(ti.bytes_acked, sizeof(buf), "bytes acked");
		TEST_ASSERT_EQ(ti.bytes_retrans, 0, "nothing resent");
		TEST_ASSERT_EQ(ti.in_flight, 0, "nothing in flight");
		TEST_ASSERT_EQ(ti.state, ESTABLISHED, "state");
	}
	test_tcp_remove_all();
}

/* One write of 200 KB: queued whole, in MSS segments; more than the send
   buffer takes: refused whole.  One ACK for all of it: one sent call. */
static void test_tcp_write_large(void)
{
	static char buf[TCP_SND_BUF + 1];
	u32_t mss, n = 0;
	struct tcp_seg *seg;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	mss = app.pcb->mss;
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, TCP_SND_BUF + 1, TCP_WRITE_FLAG_COPY), ERR_MEM,
		       "beyond the send buffer");
	TEST_ASSERT_EQ(app.pcb->snd_queuelen, 0, "nothing queued");
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 200 * 1024, TCP_WRITE_FLAG_COPY), ERR_OK, "200 KB");
	for (seg = app.pcb->unsent; seg != NULL; seg = seg->next) {
		TEST_ASSERT(seg->len == mss || seg->next == NULL, "MSS segments");
		n += seg->len;
	}
	TEST_ASSERT_EQ(n, 200 * 1024, "all of it");
	TEST_ASSERT_EQ(tcp_sndbuf(app.pcb), TCP_SND_BUF - 200 * 1024, "send buffer taken");
	app.pcb->cwnd = app.pcb->snd_wnd = 200 * 1024;	/* one flight */
	tcp_output(app.pcb);
	test_netif_drop_tx(&tn);
	c.ack = app.pcb->snd_nxt;
	TEST_ASSERT_EQ(c.ack - app.pcb->lastack, 200 * 1024, "all of it in flight");
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_calls, 1, "one sent call");
	TEST_ASSERT_EQ(app.sent_bytes, 200 * 1024, "for all of it");
	test_tcp_remove_all();
}

/* Small writes get merged into the last unsent segment, into the tailroom
   of its mbuf: one segment, one mbuf, and all of it acked and freed. */
static void test_tcp_small_writes_merge(void)
{
	char buf[300];
	u32_t bytes = 0;
	unsigned before;
	u16_t chunk;
	int i;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	before = harness_mbufs_in_use();
	memset(buf, 'c', sizeof(buf));
	/* four writes that together stay below the MSS (536 without an MSS
	   option from the peer) */
	chunk = app.pcb->mss / 8;

	for (i = 0; i < 4; i++)
		TEST_ASSERT_EQ(tcp_write(app.pcb, buf, chunk, TCP_WRITE_FLAG_COPY),
			       ERR_OK, "write");
	TEST_ASSERT(app.pcb->unsent != NULL && app.pcb->unsent->next == NULL, "one segment");
	TEST_ASSERT_EQ(app.pcb->unsent->len, 4 * chunk, "holding all four writes");
	TEST_ASSERT_EQ(app.pcb->unsent->p->nb_segs, 1, "in one mbuf");
	TEST_ASSERT_EQ(app.pcb->snd_queuelen, 1, "queue length counts one mbuf");
	tcp_output(app.pcb);
	test_conn_drain_tx(&c, &bytes);
	test_conn_send(&c, TCP_ACK, NULL, 0);
	while (app.sent_bytes < 4U * chunk) {
		u32_t b0 = bytes;
		tcp_output(app.pcb);
		test_conn_drain_tx(&c, &bytes);
		TEST_ASSERT(bytes > b0, "progress");
		test_conn_send(&c, TCP_ACK, NULL, 0);
	}
	TEST_ASSERT_EQ(app.sent_bytes, 4 * chunk, "all acked");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "merged segment freed");
	test_tcp_remove_all();
}

/* The send buffer takes the TCP_SND_BUF bytes tcp_sndbuf() says fit, in
   one write, then refuses; ACKs give it back. */
static void test_tcp_write_backpressure(void)
{
	static char buf[TCP_SND_BUF];
	int i;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(tcp_sndbuf(app.pcb), TCP_SND_BUF, "full send buffer");
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, tcp_sndbuf(app.pcb), TCP_WRITE_FLAG_COPY),
		       ERR_OK, "write what fits");
	TEST_ASSERT_EQ(tcp_sndbuf(app.pcb), 0, "the whole send buffer");
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, 1, TCP_WRITE_FLAG_COPY), ERR_MEM,
		       "write beyond send buffer rejected");
	for (i = 0; i < 100 && app.pcb->snd_buf < TCP_SND_BUF; i++) {
		tcp_output(app.pcb);
		test_conn_drain_tx(&c, NULL);
		test_conn_send(&c, TCP_ACK, NULL, 0);
	}
	TEST_ASSERT_EQ(app.pcb->snd_buf, TCP_SND_BUF, "send buffer restored by ACKs");
	test_tcp_remove_all();
}

static void test_tcp_retransmit_on_rto(void)
{
	struct test_tcp_info info;
	char buf[100];
	u32_t seq;
	int ticks;
	u32_t srtt;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	memset(buf, 'r', sizeof(buf));
	tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == 100, "data sent");
	seq = info.seq;
	srtt = app.pcb->srtt_us;	/* the handshake's */

	/* no ACK arrives: the slow timer must retransmit within the RTO */
	for (ticks = 0; ticks < 20; ticks++) {
		tcp_slowtmr();
		if (test_conn_pop_tx(&c, &info))
			break;
	}
	TEST_ASSERT(ticks < 20, "retransmitted");
	TEST_ASSERT_EQ(info.seq, seq, "same sequence number");
	TEST_ASSERT_EQ(info.len, 100, "same payload");
	TEST_ASSERT_EQ(app.pcb->nrtx, 1, "retransmission counted");

	c.ack = seq + 100;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 100, "acked after retransmit");
	TEST_ASSERT_EQ(app.pcb->nrtx, 0, "rtx counter reset");
	{
		struct tcp_conn_info ti;

		tcp_get_info(app.pcb, &ti);
		TEST_ASSERT_EQ(ti.srtt_us, srtt, "no RTT from a retransmitted segment (Karn)");
		TEST_ASSERT_EQ(ti.bytes_retrans, 100, "resent bytes counted");
		TEST_ASSERT_EQ(ti.segs_retrans, 1, "one segment resent");
		TEST_ASSERT_EQ(ti.timeouts, 1, "one RTO");
	}
	test_tcp_remove_all();
}

/* The RTO stays backed off until an RTT sample (RFC 6298 5), which the ACK
   of a resent segment is not (Karn).  Brought back by any ACK of new data,
   a path whose RTT had grown past the RTO timed every segment out once,
   for ever. */
static void test_tcp_rto_backoff_until_sample(void)
{
	struct test_tcp_info info;
	char buf[100] = { 0 };
	s16_t rto;
	int i;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	rto = app.pcb->rto;
	TEST_ASSERT_EQ(rto, tcp_rto_ticks(app.pcb), "from the handshake's RTT");
	for (i = 1; i <= 2; i++) {
		tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
		tcp_output(app.pcb);
		TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == 100, "sent");
		TEST_ASSERT(rto_fires(&info) && info.len == 100, "RTO");
		TEST_ASSERT_EQ(app.pcb->rto, rto << i, "doubled");
		c.ack = info.seq + 100;
		test_conn_send(&c, TCP_ACK, NULL, 0);
		TEST_ASSERT_EQ(app.sent_bytes, i * 100, "the resent segment acknowledged");
		TEST_ASSERT_EQ(app.pcb->nrtx, 0, "the retries start over");
		TEST_ASSERT_EQ(app.pcb->rto, rto << i, "no RTT sample: still backed off");
	}
	tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == 100, "sent");
	c.ack = info.seq + 100;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 300, "a segment sent once acknowledged");
	TEST_ASSERT_EQ(app.pcb->rto, rto, "an RTT sample: the RTO it gives");
	test_tcp_remove_all();
}

/* A send the interface refused is not a transmission: the one that
   follows is the first -- timed for the RTT, not counted as resent. */
static void test_tcp_failed_send_not_recorded(void)
{
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	char buf[100] = { 0 };
	u32_t srtt;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	srtt = app.pcb->srtt_us;
	tn.fail = 1;
	tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
	TEST_ASSERT(tcp_output(app.pcb) != ERR_OK, "send refused");
	tn.fail = 0;
	TEST_ASSERT(app.pcb->unsent != NULL && app.pcb->unacked == NULL, "still to be sent");
	TEST_ASSERT_EQ(app.pcb->unsent->xmit_us, 0, "never sent");
	TEST_ASSERT_EQ(tcp_output(app.pcb), ERR_OK, "sent");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == 100, "on the wire");
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.bytes_sent, 100, "sent once");
	TEST_ASSERT_EQ(ti.segs_retrans, 0, "nothing resent");
	spin_us(30 * 1000);
	c.ack = info.seq + 100;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 100, "acknowledged");
	TEST_ASSERT(app.pcb->srtt_us > srtt, "its RTT sampled");
	test_tcp_remove_all();
}

/* Sends that fail here, with nothing in flight, are retried by the
   retransmission timer, backed off -- but nothing was lost on the path:
   no congestion response.  Each retry counted as a first timeout: ssthresh
   was at two segments after the second. */
static void test_tcp_failed_send_no_congestion_response(void)
{
	struct test_tcp_info info;
	struct tcp_conn_info ti;
	char buf[100] = { 0 };
	u32_t cwnd, ssthresh;
	s16_t rto;
	int ticks;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	cwnd = app.pcb->cwnd;
	ssthresh = app.pcb->ssthresh;
	rto = app.pcb->rto;
	tn.fail = 1;
	tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
	TEST_ASSERT(tcp_output(app.pcb) != ERR_OK, "send refused");
	for (ticks = 0; ticks < 40 && app.pcb->nrtx < 3; ticks++)
		tcp_slowtmr();
	tn.fail = 0;
	TEST_ASSERT_EQ(app.pcb->nrtx, 3, "retried by the timer");
	TEST_ASSERT_EQ(app.pcb->rto, rto << 3, "backed off");
	TEST_ASSERT_EQ(app.pcb->ssthresh, ssthresh, "ssthresh kept");
	TEST_ASSERT_EQ(app.pcb->cwnd, cwnd, "window kept");
	tcp_get_info(app.pcb, &ti);
	TEST_ASSERT_EQ(ti.timeouts, 0, "no timeout of anything sent");
	for (ticks = 0; ticks < 40 && !test_conn_pop_tx(&c, &info); ticks++)
		tcp_slowtmr();
	TEST_ASSERT(ticks < 40 && info.len == 100, "sent once the interface takes it");
	c.ack = info.seq + 100;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 100, "acknowledged");
	test_tcp_remove_all();
}

/* The driver keeps the mbufs it was handed (a NIC does, until TX
   completion); retransmissions must still go out, from a copy. */
static void test_tcp_retransmit_while_driver_holds(void)
{
	struct test_tcp_info info;
	char buf[100];
	u32_t seq;
	int ticks;
	unsigned before;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	before = harness_mbufs_in_use();
	tn.hold = 1;
	memset(buf, 'h', sizeof(buf));
	tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == 100, "data sent");
	seq = info.seq;
	TEST_ASSERT_EQ(tn.nheld, 1, "driver holds the segment");
	/* as an Ethernet netif hands it over: the frame starts at its header */
	rte_pktmbuf_prepend(tn.held[0], SIZEOF_ETH_HDR);

	/* fast retransmit on three duplicate ACKs, although the original is
	   still with the driver */
	for (ticks = 0; ticks < 3; ticks++)
		test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, c.wnd, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "fast retransmit");
	TEST_ASSERT(info.seq == seq && info.len == 100, "same segment again");
	TEST_ASSERT((uintptr_t)app.pcb->unacked->tcphdr % 4 == 0,
		    "the copy's TCP header is aligned for the option words");
	TEST_ASSERT_EQ(tn.nheld, 2, "driver holds both transmissions");

	/* RTO, same situation */
	for (ticks = 0; ticks < 20; ticks++) {
		tcp_slowtmr();
		if (test_conn_pop_tx(&c, &info))
			break;
	}
	TEST_ASSERT(ticks < 20, "retransmitted on RTO");
	TEST_ASSERT_EQ(info.seq, seq, "same sequence number");
	TEST_ASSERT_EQ(info.len, 100, "same payload");
	TEST_ASSERT_EQ(tn.nheld, 3, "driver holds three");

	tn.hold = 0;
	test_netif_release(&tn);
	c.ack = seq + 100;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 100, "acked");
	TEST_ASSERT(app.pcb->unacked == NULL && app.pcb->unsent == NULL, "nothing outstanding");
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "originals and copies freed");
	test_tcp_remove_all();
}

/* A driver that moved the data pointer of what it was handed (the TAP PMD
   with checksum offload) must not throw a retransmission off: the segment
   is rewound from its own record, not from the mbuf's metadata. */
static void test_tcp_retransmit_after_driver_moved_data(void)
{
	struct test_tcp_info info;
	struct rte_mbuf *m;
	char buf[2000];
	u32_t seq;
	int ticks;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	memset(buf, 'q', sizeof(buf));
	tn.mangle = 1;
	tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "data sent");
	seq = info.seq;
	test_netif_drop_tx(&tn);
	for (ticks = 0; ticks < 20; ticks++) {
		tcp_slowtmr();
		if ((m = test_netif_pop_tx(&tn)) != NULL)
			break;
	}
	tn.mangle = 0;
	TEST_ASSERT(ticks < 20, "retransmitted on RTO");
	TEST_ASSERT(test_tcp_decode(m, &info) == 0, "a TCP segment");
	TEST_ASSERT_EQ(info.seq, seq, "same sequence number");
	TEST_ASSERT_EQ(info.len, app.pcb->mss, "a whole segment");
	TEST_ASSERT_EQ(test_transport_cksum(m, IP_PROTO_TCP,
					    rte_pktmbuf_pkt_len(m) -
					    (IP_IS_V6(&c.peer_ip) ? IP6_HLEN : IP_HLEN),
					    c.local_ip, &c.peer_ip), 0, "checksum valid");
	rte_pktmbuf_free(m);
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

static void test_tcp_max_retransmissions_abort(void)
{
	char buf[10];
	int ticks;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
	tcp_output(app.pcb);
	for (ticks = 0; ticks < 10000 && app.pcb != NULL; ticks++) {
		tcp_slowtmr();
		test_netif_drop_tx(&tn);
	}
	TEST_ASSERT(app.pcb == NULL, "connection aborted");
	TEST_ASSERT_EQ(app.err_calls, 1, "error callback");
	TEST_ASSERT_EQ(app.last_err, ERR_ABRT, "ERR_ABRT");
	test_tcp_remove_all();
}

/* ---- windows --------------------------------------------------------- */

/* Peer closes its window: we must probe, then resume when it reopens. */
static void test_tcp_zero_window_probe(void)
{
	struct test_tcp_info info;
	char buf[100];
	int ticks, probes = 0;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	memset(buf, 'z', sizeof(buf));

	/* a shrink to zero is honoured even on a pure duplicate ACK */
	test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, 1000, NULL, 0);
	TEST_ASSERT_EQ(app.pcb->snd_wnd, c.wnd, "shrink to 1000 on a dup ACK ignored");
	test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, 0, NULL, 0);
	TEST_ASSERT_EQ(app.pcb->snd_wnd, 0, "shrink to zero on a dup ACK honoured");
	tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
	tcp_output(app.pcb);
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "nothing sent into a zero window");

	for (ticks = 0; ticks < 40 && probes < 2; ticks++) {
		tcp_slowtmr();
		while (test_conn_pop_tx(&c, &info)) {
			if (info.len == 1)
				probes++;
		}
	}
	TEST_ASSERT_EQ(probes, 2, "zero-window probes sent while closed");
	TEST_ASSERT_EQ(app.sent_bytes, 0, "nothing acked yet");

	/* window opens: the pending data goes out and gets acked */
	c.ack = app.pcb->lastack + 1;	/* the probed byte */
	test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, c.wnd, NULL, 0);
	tcp_output(app.pcb);
	test_conn_drain_tx(&c, NULL);
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, sizeof(buf), "all data acked after reopen");
	TEST_ASSERT(app.pcb->unsent == NULL && app.pcb->unacked == NULL, "queues empty");
	test_tcp_remove_all();
}

/* One byte waits on a zero window; the probe carries it and the peer
   acknowledges it with the window open: the persist timer has nothing left
   to probe with and stops (it used to assert). */
static void test_tcp_persist_ends_when_probe_acked(void)
{
	struct test_tcp_info info;
	int ticks, probes = 0;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, 0, NULL, 0);
	tcp_write(app.pcb, "1", 1, TCP_WRITE_FLAG_COPY);
	tcp_output(app.pcb);
	for (ticks = 0; ticks < 40 && probes == 0; ticks++) {
		tcp_slowtmr();
		while (test_conn_pop_tx(&c, &info))
			probes += info.len == 1;
	}
	TEST_ASSERT_EQ(probes, 1, "the byte went out as a probe");
	c.ack = app.pcb->snd_nxt;
	test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, c.wnd, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 1, "probe byte acknowledged");
	for (ticks = 0; ticks < 10; ticks++)
		tcp_slowtmr();
	TEST_ASSERT_EQ(app.pcb->persist_backoff, 0, "persist timer stopped");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* The window reopens to a multiple of 64 KB (scaled) while the output
   that would stop the persist timer fails: its split of the head is bounded
   by the MSS, not by a 16-bit cut of the window, which is 0 (it panicked). */
static void test_tcp_persist_large_window(void)
{
	struct test_tcp_info info;
	char buf[1000];
	int ticks;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	memset(buf, 'w', sizeof(buf));
	test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, 0, NULL, 0);
	test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, 100, NULL, 0);
	TEST_ASSERT_EQ(app.pcb->snd_wnd, 100, "peer window");
	tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
	tcp_output(app.pcb);
	TEST_ASSERT(app.pcb->persist_backoff != 0, "persist armed");
	netif_set_link_down(&tn.netif);
	app.pcb->snd_wnd = 0x10000;
	for (ticks = 0; ticks < 5; ticks++)
		tcp_slowtmr();
	TEST_ASSERT(app.pcb->persist_backoff > 1, "persist fired, output failed");
	netif_set_link_up(&tn.netif);
	test_netif_drop_tx(&tn);
	tcp_slowtmr();
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "the head went out");
	TEST_ASSERT_EQ(info.len, RTE_MIN(sizeof(buf), (size_t)app.pcb->mss), "head");
	TEST_ASSERT_EQ(app.pcb->persist_backoff, 0, "persist timer stopped");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* The persist timer splits a segment that carries the FIN to fit a small
   window: the FIN (and PSH) go with the remainder, not with the head --
   the peer saw the end of the stream there, and the remainder was never
   accepted. */
static void test_tcp_persist_split_keeps_fin(void)
{
	struct test_tcp_info info;
	char buf[500];		/* one segment at the default MSS */
	u32_t base;
	int ticks;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	memset(buf, 'f', sizeof(buf));
	base = c.ack;
	test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, 0, NULL, 0);
	test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, 100, NULL, 0);
	TEST_ASSERT_EQ(app.pcb->snd_wnd, 100, "peer window");
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	TEST_ASSERT_EQ(tcp_close(app.pcb), ERR_OK, "close");
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "nothing fits the window");
	for (ticks = 0; ticks < 20 && !test_conn_pop_tx(&c, &info); ticks++)
		tcp_slowtmr();
	TEST_ASSERT(ticks < 20, "persist sent what fits");
	TEST_ASSERT(info.seq == base && info.len == 100, "the first 100 bytes");
	TEST_ASSERT(!(info.flags & (TCP_FIN | TCP_PSH)), "no FIN or PSH before the end");
	test_conn_send_raw(&c, c.seq, base + 100, TCP_ACK, 65535, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "the window opened");
	TEST_ASSERT(info.seq == base + 100 && info.len == 400, "the remainder");
	TEST_ASSERT_EQ(info.flags & (TCP_FIN | TCP_PSH), TCP_FIN | TCP_PSH, "with the FIN and PSH");
	test_conn_send_raw(&c, c.seq, base + 501, TCP_ACK, 65535, NULL, 0);
	TEST_ASSERT(!TAILQ_EMPTY(&tcp_active_pcbs) &&
		    TAILQ_FIRST(&tcp_active_pcbs)->state == FIN_WAIT_2, "FIN acknowledged");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* Once closed, the application cannot abort: a peer that answers every
   probe of a zero or 1-byte window would hold the send queue for ever.
   The connection is reset 2 MSL after the close (not after its last
   segment before it). */
static void test_tcp_closed_persist_reset(void)
{
	struct test_tcp_info info;
	char buf[4000];
	u32_t ticks;
	u16_t wnd;
	int probes, rst;

	memset(buf, 'o', sizeof(buf));
	for (wnd = 0; wnd <= 1; wnd++) {
		TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
		test_netif_drop_tx(&tn);
		test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, 0, NULL, 0);
		test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, wnd, NULL, 0);
		TEST_ASSERT_EQ(app.pcb->snd_wnd, wnd, "peer window");
		tcp_ticks += 2 * TCP_MSL / TCP_SLOW_INTERVAL;
		tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
		TEST_ASSERT_EQ(tcp_close(app.pcb), ERR_OK, "close");
		probes = rst = 0;
		for (ticks = 0; ticks <= 2 * TCP_MSL / TCP_SLOW_INTERVAL; ticks++) {
			TEST_ASSERT(app.pcb != NULL, "held until 2 MSL after the close");
			tcp_slowtmr();
			while (test_conn_pop_tx(&c, &info)) {
				if (info.flags & TCP_RST) {
					rst++;
				} else if (info.len == 1) {
					probes++;
					c.ack = info.seq + wnd;	/* a zero window takes nothing */
					test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, wnd, NULL, 0);
				}
			}
		}
		TEST_ASSERT(probes > 1, "probes answered");
		TEST_ASSERT(app.pcb == NULL && TAILQ_EMPTY(&tcp_active_pcbs), "removed");
		TEST_ASSERT_EQ(app.last_err, ERR_ABRT, "ERR_ABRT");
		TEST_ASSERT_EQ(rst, 1, "with a RST");
		test_tcp_remove_all();
	}
}

/* Closed with data queued and a one-MSS window: a peer acking a full
   segment every 8 ticks keeps it past 2 MSL; FIN-WAIT-2 then times out
   from its entry, not from the close. */
static void test_tcp_closed_progress_not_reset(void)
{
	static char buf[64 * 1024];
	struct test_tcp_info info;
	u32_t ticks = 0, end;
	int rounds = 0, rst = 0;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, 0, NULL, 0);
	c.wnd = app.pcb->mss;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.pcb->snd_wnd, c.wnd, "peer window");
	TEST_ASSERT_EQ(tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY), ERR_OK, "write");
	TEST_ASSERT_EQ(tcp_close(app.pcb), ERR_OK, "close");
	while (app.pcb != NULL && app.pcb->state == FIN_WAIT_1) {
		TEST_ASSERT(++rounds < 1000, "progress");
		tcp_ticks += 7;
		tcp_slowtmr();
		ticks += 8;
		while (test_conn_pop_tx(&c, &info)) {
			end = info.seq + info.len + ((info.flags & TCP_FIN) ? 1 : 0);
			rst += !!(info.flags & TCP_RST);
			if (TCP_SEQ_GT(end, c.ack))
				c.ack = end;
		}
		test_conn_send(&c, TCP_ACK, NULL, 0);
	}
	TEST_ASSERT(app.pcb != NULL && rst == 0, "not reset while making progress");
	TEST_ASSERT(ticks > 2 * TCP_MSL / TCP_SLOW_INTERVAL, "for more than 2 MSL");
	TEST_ASSERT_EQ(app.pcb->state, FIN_WAIT_2, "FIN_WAIT_2");
	TEST_ASSERT_EQ(app.sent_bytes, sizeof(buf), "all of it acked");
	for (ticks = 0; ticks < TCP_FIN_WAIT_TIMEOUT / TCP_SLOW_INTERVAL; ticks++)
		tcp_slowtmr();
	TEST_ASSERT(app.pcb != NULL, "FIN-WAIT-2 times out from its entry");
	tcp_slowtmr();
	TEST_ASSERT(app.pcb == NULL, "and no later");
	test_tcp_remove_all();
}

/* A segment older than the last window update (reordered) does not
   change the window, even to close it. */
static void test_tcp_reordered_segment_keeps_window(void)
{
	u32_t first;
	char d[100];

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	memset(d, 'r', sizeof(d));
	first = c.seq;
	test_conn_send_raw(&c, first + 100, c.ack, TCP_ACK, 40000, d, sizeof(d));
	TEST_ASSERT_EQ(app.pcb->snd_wnd, 40000, "window from the later segment");
	test_conn_send_raw(&c, first, c.ack, TCP_ACK, 0, d, sizeof(d));
	TEST_ASSERT_EQ(app.pcb->snd_wnd, 40000, "the earlier one does not close it");
	c.seq = first + 200;
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* RFC 9293 3.10.7.4: a segment outside the receive window, or acking what
   was never sent, draws an ACK and changes nothing; one without the ACK bit
   is dropped; an old ACK does not move the window. */
static void test_tcp_unacceptable_segment(void)
{
	struct test_tcp_info info;
	char d[10];
	tcpwnd_size_t wnd;
	u32_t wl1, wl2, rcv_nxt;
	unsigned before;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	before = harness_mbufs_in_use();
	memset(d, 'u', sizeof(d));
	tcp_write(app.pcb, "in flight", 9, TCP_WRITE_FLAG_COPY);
	tcp_output(app.pcb);
	test_netif_drop_tx(&tn);
	wnd = app.pcb->snd_wnd;
	wl1 = app.pcb->snd_wl1;
	wl2 = app.pcb->snd_wl2;
	rcv_nxt = app.pcb->rcv_nxt;

	test_conn_send_raw(&c, c.seq + 0x80000000u, c.ack, TCP_ACK, 0, NULL, 0);
	TEST_ASSERT_EQ(app.pcb->snd_wnd, wnd, "window kept (seq far away)");
	TEST_ASSERT_EQ(app.pcb->snd_wl1, wl1, "wl1 kept (seq far away)");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && (info.flags & TCP_ACK), "ACKed (seq far away)");
	TEST_ASSERT_EQ(info.seq, app.pcb->snd_nxt, "ACK seq");
	TEST_ASSERT_EQ(info.ack, rcv_nxt, "ACK ack");

	test_conn_send_raw(&c, c.seq, app.pcb->snd_nxt + 1000, TCP_ACK | TCP_PSH, 1000, d, sizeof(d));
	TEST_ASSERT_EQ(app.pcb->snd_wnd, wnd, "window kept (ack beyond snd_nxt)");
	TEST_ASSERT_EQ(app.pcb->snd_wl2, wl2, "wl2 kept (ack beyond snd_nxt)");
	TEST_ASSERT_EQ(app.pcb->rcv_nxt, rcv_nxt, "data dropped (ack beyond snd_nxt)");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && (info.flags & TCP_ACK), "ACKed (ack beyond snd_nxt)");
	TEST_ASSERT_EQ(info.ack, rcv_nxt, "ACK ack");

	test_conn_send_raw(&c, c.seq, c.ack, TCP_PSH, c.wnd, d, sizeof(d));
	TEST_ASSERT_EQ(app.pcb->rcv_nxt, rcv_nxt, "data dropped (no ACK bit)");
	TEST_ASSERT_EQ(app.recv_bytes, 0, "nothing delivered");
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "no reply (no ACK bit)");

	test_conn_send_raw(&c, c.seq + 1, c.ack - 1, TCP_ACK, 0, NULL, 0);
	TEST_ASSERT_EQ(app.pcb->snd_wnd, wnd, "window kept (old ACK)");

	c.ack = app.pcb->snd_nxt;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.sent_bytes, 9, "data acked");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "nothing held");
	test_netif_drop_tx(&tn);
	test_tcp_remove_all();
}

/* Our window closes when the application does not read: data beyond it
   is trimmed, window 0 is announced, and reading reopens it. */
static void test_tcp_receive_window_closes_and_reopens(void)
{
	struct test_tcp_info info, last;
	char seg[1448];
	u32_t wnd0, delivered = 0;
	int n = 0;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	memset(seg, 'w', sizeof(seg));
	app.hold = 1;
	wnd0 = app.pcb->rcv_wnd;

	/* fill the window; the last segment overruns it and is trimmed */
	while (app.pcb->rcv_wnd > 0 && n < 100) {
		u32_t before = app.pcb->rcv_nxt;
		test_conn_send(&c, TCP_ACK | TCP_PSH, seg, sizeof(seg));
		delivered += app.pcb->rcv_nxt - before;
		n++;
	}
	TEST_ASSERT_EQ(app.pcb->rcv_wnd, 0, "window closed");
	TEST_ASSERT_EQ(delivered, wnd0, "exactly a window of data delivered");
	TEST_ASSERT_EQ(app.recv_bytes, wnd0, "app saw the same amount");
	c.seq = app.pcb->rcv_nxt;		/* resend from the trimmed byte */
	last.wnd = 1;
	tcp_fasttmr();
	while (test_conn_pop_tx(&c, &info))
		last = info;
	TEST_ASSERT_EQ(last.wnd, 0, "zero window announced");

	/* more data into a closed window is not delivered */
	test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK | TCP_PSH, c.wnd, seg, sizeof(seg));
	TEST_ASSERT_EQ(app.recv_bytes, wnd0, "nothing delivered into a closed window");
	test_netif_drop_tx(&tn);
	test_conn_send_raw(&c, c.seq, c.ack, TCP_ACK, c.wnd, NULL, 0);
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "pure ACK into a closed window draws no ACK");

	/* application reads: window update goes out, data flows again */
	app.hold = 0;
	tcp_recved(app.pcb, app.held);
	app.held = 0;
	TEST_ASSERT_EQ(app.pcb->rcv_wnd, wnd0, "window restored");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.wnd > 0, "window update sent");
	test_conn_send(&c, TCP_ACK | TCP_PSH, seg, sizeof(seg));
	TEST_ASSERT_EQ(app.recv_bytes, wnd0 + sizeof(seg), "data delivered again");
	test_tcp_remove_all();
}

/* The peer's window shrinks after we sent a segment it then drops; once the
   retransmission has been cut down to the window, pure ACKs for incoming
   data must not use the old snd_nxt: with a zero window the peer requires
   SEG.SEQ == RCV.NXT and would discard them, stalling both directions. */
static void test_tcp_ack_seqno_within_peer_window(void)
{
	struct test_tcp_info info;
	char buf[1000], in[100];
	u32_t iss, rcv_nxt_peer;
	int ticks, acks = 0, bad = 0;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	memset(buf, 's', sizeof(buf));
	memset(in, 'i', sizeof(in));
	iss = app.pcb->snd_nxt;

	tcp_write(app.pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len > 0, "first segment sent");
	TEST_ASSERT_EQ(info.seq, iss, "first segment seq");
	test_netif_drop_tx(&tn);
	rcv_nxt_peer = iss;		/* the peer drops it: its window shrank to 0 */

	/* the peer's app stopped reading: window 0 announced on a pure ACK */
	test_conn_send_raw(&c, c.seq, rcv_nxt_peer, TCP_ACK, 0, NULL, 0);
	TEST_ASSERT_EQ(app.pcb->snd_wnd, 0, "peer window closed");
	test_conn_send_raw(&c, c.seq, rcv_nxt_peer, TCP_ACK | TCP_PSH, 0, in, 10);
	c.seq += 10;
	TEST_ASSERT(TCP_SEQ_GT(app.pcb->snd_nxt, rcv_nxt_peer), "snd_nxt ahead of peer");

	/* every ACK we now send must start exactly at the peer's rcv_nxt */
	tcp_fasttmr();
	for (ticks = 0; ticks < 20; ticks++)
		tcp_slowtmr();
	test_conn_send_raw(&c, c.seq, rcv_nxt_peer, TCP_ACK | TCP_PSH, 0, in, 100);
	c.seq += 100;
	tcp_fasttmr();
	while (test_conn_pop_tx(&c, &info)) {
		if (info.len != 0)
			continue;	/* zero-window probes carry a byte */
		acks++;
		if (info.seq != rcv_nxt_peer)
			bad++;
	}
	TEST_ASSERT(acks > 0, "incoming data was acked");
	TEST_ASSERT_EQ(bad, 0, "ACK seq clamped to the peer's window");
	TEST_ASSERT_EQ(app.recv_bytes, 110, "data delivered meanwhile");
	test_tcp_remove_all();
}

/* Keepalive set on the listener: the accepted connection inherits it (and
   Nagle's setting), gets probed when idle and, when the peer never
   answers, aborted.  An interval under the slow tick still gets every
   probe out. */
static void test_tcp_keepalive(void)
{
	static const u32_t intvls[] = { 1000, 200 };
	struct test_tcp_info info;
	struct tcp_pcb *lpcb;
	unsigned int i;
	int ticks, probes;

	for (i = 0; i < RTE_DIM(intvls); i++) {
		test_conn_reset(&c);
		lpcb = tcp_new();
		TEST_ASSERT(lpcb != NULL, "tcp_new");
		tcp_bind(lpcb, IP_ANY_TYPE, c.local_port);
		tcp_listen(lpcb);
		tcp_set_keepalive(lpcb, 2000, intvls[i], 3);
		tcp_nagle_disable(lpcb);
		TEST_ASSERT(test_conn_accept(&c, lpcb), "open");
		test_netif_drop_tx(&tn);
		TEST_ASSERT(ip_get_option(app.pcb, SOF_KEEPALIVE), "keepalive inherited");
		TEST_ASSERT_EQ(app.pcb->keep_idle, 2000, "idle inherited");
		TEST_ASSERT_EQ(app.pcb->keep_cnt, 3, "count inherited");
		TEST_ASSERT(tcp_nagle_disabled(app.pcb), "Nagle setting inherited");

		probes = 0;
		for (ticks = 0; ticks < 40 && app.pcb != NULL; ticks++) {
			tcp_slowtmr();
			while (test_conn_pop_tx(&c, &info)) {
				if (info.len == 0 && (info.flags & TCP_ACK) &&
				    !(info.flags & TCP_RST))
					probes++;
			}
		}
		TEST_ASSERT_EQ(probes, 3, "every keepalive probe sent");
		TEST_ASSERT(app.pcb == NULL, "connection aborted after unanswered probes");
		TEST_ASSERT_EQ(app.last_err, ERR_ABRT, "ERR_ABRT");
	}
	test_tcp_remove_all();
}

/* Shut down for receive only: still open, so a peer that keeps talking
   keeps keepalive from aborting it. */
static void test_tcp_shut_rd_keepalive(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *lpcb;
	int ticks, rst = 0;

	test_conn_reset(&c);
	lpcb = tcp_new();
	TEST_ASSERT(lpcb != NULL, "tcp_new");
	tcp_bind(lpcb, IP_ANY_TYPE, c.local_port);
	tcp_listen(lpcb);
	tcp_set_keepalive(lpcb, 2000, 1000, 3);
	TEST_ASSERT(test_conn_accept(&c, lpcb), "open");
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(tcp_shutdown(app.pcb, 1, 0), ERR_OK, "shutdown rx");
	for (ticks = 0; ticks < 40 && app.pcb != NULL; ticks++) {
		tcp_slowtmr();
		test_conn_send(&c, TCP_ACK, NULL, 0);
		while (test_conn_pop_tx(&c, &info))
			rst += !!(info.flags & TCP_RST);
	}
	TEST_ASSERT(app.pcb != NULL && rst == 0, "not aborted");
	TEST_ASSERT_EQ(app.pcb->state, ESTABLISHED, "ESTABLISHED");
	test_tcp_remove_all();
}

/* ---- teardown -------------------------------------------------------- */

/* Closed after a long idle period: input no longer refreshes the timer, so
   FIN-WAIT-2 and TIME-WAIT count from their entry. */
static void test_tcp_active_close(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *pcb;
	u32_t ticks;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	pcb = app.pcb;

	tcp_ticks += 2 * TCP_MSL / TCP_SLOW_INTERVAL;
	TEST_ASSERT_EQ(tcp_close(pcb), ERR_OK, "close");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && (info.flags & TCP_FIN), "FIN sent");
	TEST_ASSERT_EQ(pcb->state, FIN_WAIT_1, "FIN_WAIT_1");
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(pcb->state, FIN_WAIT_2, "FIN_WAIT_2");
	for (ticks = 0; ticks < TCP_FIN_WAIT_TIMEOUT / TCP_SLOW_INTERVAL; ticks++)
		tcp_slowtmr();
	TEST_ASSERT(TAILQ_FIRST(&tcp_active_pcbs) == pcb, "FIN-WAIT-2 times out from its entry");
	test_conn_send(&c, TCP_FIN | TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(pcb->state, TIME_WAIT, "TIME_WAIT");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.ack == c.seq, "peer FIN acked");
	for (ticks = 0; ticks < 2 * TCP_MSL / TCP_SLOW_INTERVAL; ticks++)
		tcp_slowtmr();
	TEST_ASSERT(TAILQ_FIRST(&tcp_tw_pcbs) == pcb, "TIME-WAIT lasts 2 MSL from its entry");
	tcp_slowtmr();
	TEST_ASSERT(TAILQ_EMPTY(&tcp_tw_pcbs), "and no longer");
	test_tcp_remove_all();
}

/* The FINs cross: the peer's arrives before its ACK of ours. */
static void test_tcp_simultaneous_close(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *pcb;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	pcb = app.pcb;

	TEST_ASSERT_EQ(tcp_close(pcb), ERR_OK, "close");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && (info.flags & TCP_FIN), "FIN sent");
	TEST_ASSERT_EQ(pcb->state, FIN_WAIT_1, "FIN_WAIT_1");
	c.ack = info.seq;
	test_conn_send(&c, TCP_FIN | TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(pcb->state, CLOSING, "CLOSING");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.ack == c.seq, "peer FIN acked");
	c.ack++;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(pcb->state, TIME_WAIT, "TIME_WAIT");
	TEST_ASSERT(TAILQ_FIRST(&tcp_tw_pcbs) == pcb, "on TIME_WAIT list");
	test_tcp_remove_all();
}

/* The peer reuses its port while we hold the old connection in TIME-WAIT
   (RFC 1122 4.2.2.13): an old duplicate SYN gets the old connection's ACK,
   and so does one numbered past it while no listener would take it; with
   a listener that one opens a new connection, numbered above anything
   the old one sent. */
static void test_tcp_timewait_reopen(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *lpcb, *pcb;
	u32_t old_nxt, old_seq;

	lpcb = test_conn_open_passive(&c);
	TEST_ASSERT(lpcb != NULL, "open");
	test_netif_drop_tx(&tn);
	pcb = app.pcb;
	TEST_ASSERT_EQ(tcp_close(pcb), ERR_OK, "close");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && (info.flags & TCP_FIN), "FIN sent");
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_FIN | TCP_ACK, NULL, 0);
	c.seq++;
	TEST_ASSERT_EQ(pcb->state, TIME_WAIT, "TIME_WAIT");
	test_netif_drop_tx(&tn);
	old_nxt = pcb->snd_nxt;
	old_seq = c.seq;

	c.seq = old_seq - 1000;	/* an old duplicate */
	test_conn_send_raw(&c, c.seq, 0, TCP_SYN, c.wnd, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_ACK, "the old connection's ACK");
	TEST_ASSERT(TAILQ_FIRST(&tcp_tw_pcbs) == pcb, "still in TIME_WAIT");

	TEST_ASSERT_EQ(tcp_close(lpcb), ERR_OK, "close the listener");
	test_conn_send_raw(&c, old_seq + 100000, 0, TCP_SYN, c.wnd, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_ACK, "no listener: the old connection's ACK");
	TEST_ASSERT(TAILQ_FIRST(&tcp_tw_pcbs) == pcb, "no listener: still in TIME_WAIT");

	lpcb = tcp_new();
	TEST_ASSERT(lpcb != NULL, "tcp_new");
	ip_set_option(lpcb, SOF_REUSEADDR);
	TEST_ASSERT_EQ(tcp_bind(lpcb, IP_ANY_TYPE, c.local_port), ERR_OK, "bind beside TIME_WAIT");
	TEST_ASSERT_EQ(tcp_listen(lpcb), ERR_OK, "listen");
	tcp_arg(lpcb, &app);
	tcp_accept(lpcb, test_app_accept);
	app.pcb = NULL;
	c.seq = old_seq + 100000;
	test_conn_send_raw(&c, c.seq, 0, TCP_SYN, c.wnd, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK");
	TEST_ASSERT(TCP_SEQ_GT(info.seq, old_nxt), "a higher ISN");
	TEST_ASSERT(TAILQ_FIRST(&tcp_tw_pcbs) == NULL, "TIME_WAIT gone");
	c.seq++;
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(app.pcb != NULL && app.pcb->state == ESTABLISHED, "the new connection");
	test_tcp_remove_all();
}

/* A segment for a 4-tuple a pcb holds on another netif is dropped, not
   handed to a listener: a second pcb with the tuple would displace the
   first from the lookup table. */
static void tuple_on_other_netif(struct test_netif *tn2)
{
	struct test_tcp_info info;
	struct tcp_pcb *pcb;
	u32_t calls;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	pcb = app.pcb;
	tcp_bind_netif(pcb, &tn.netif);

	calls = tn.tx_calls + tn2->tx_calls;
	test_ip_input(tn2, test_tcp_segment(&c.peer_ip, c.peer_port, c.local_ip,
					    c.local_port, c.seq + 100000, 0, TCP_SYN,
					    c.wnd, NULL, 0));
	TEST_ASSERT_EQ(tn.tx_calls + tn2->tx_calls, calls, "nothing sent");
	TEST_ASSERT(tcp_pcbs_sane(), "one pcb per 4-tuple");
	TEST_ASSERT(tcp_pcb_lookup(&tcp_active_pcbs, c.local_ip, c.local_port,
				   &c.peer_ip, c.peer_port) == pcb, "found by its tuple");
	test_conn_send(&c, TCP_ACK | TCP_PSH, "hi", 2);
	TEST_ASSERT_EQ(app.recv_bytes, 2, "the connection still takes data");
	test_netif_drop_tx(&tn);

	TEST_ASSERT_EQ(tcp_close(pcb), ERR_OK, "close");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && (info.flags & TCP_FIN), "FIN sent");
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_FIN | TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(pcb->state, TIME_WAIT, "TIME_WAIT");
	test_netif_drop_tx(&tn);

	calls = tn.tx_calls + tn2->tx_calls;
	test_ip_input(tn2, test_tcp_segment(&c.peer_ip, c.peer_port, c.local_ip,
					    c.local_port, c.seq + 100000, 0, TCP_SYN,
					    c.wnd, NULL, 0));
	TEST_ASSERT_EQ(tn.tx_calls + tn2->tx_calls, calls, "nothing sent in TIME-WAIT");
	TEST_ASSERT(TAILQ_EMPTY(&tcp_active_pcbs), "no new connection");
	TEST_ASSERT(TAILQ_FIRST(&tcp_tw_pcbs) == pcb, "still in TIME-WAIT");
}

static void test_tcp_tuple_on_other_netif(void)
{
	static struct test_netif tn2;

	test_netif_add(&tn2, "192.168.9.1", "255.255.255.0");
	test_netif_add_ip6(&tn2, "fc00:9::1");
	netif_set_default(&tn.netif);
	tuple_on_other_netif(&tn2);
	test_tcp_remove_all();
	test_netif_remove(&tn2);
	TEST_ASSERT(tcp_pcbs_sane(), "lists consistent");
}

static void test_tcp_passive_close(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *pcb;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	pcb = app.pcb;

	test_conn_send(&c, TCP_FIN | TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.closed, 1, "recv(NULL) on peer FIN");
	TEST_ASSERT_EQ(pcb->state, CLOSE_WAIT, "CLOSE_WAIT");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.ack == c.seq, "FIN acked");
	test_conn_send_raw(&c, c.seq - 1, c.ack, TCP_FIN | TCP_ACK, c.wnd, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.ack == c.seq,
		    "retransmitted FIN acked in CLOSE_WAIT");

	TEST_ASSERT_EQ(tcp_close(pcb), ERR_OK, "close");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && (info.flags & TCP_FIN), "our FIN sent");
	TEST_ASSERT_EQ(pcb->state, LAST_ACK, "LAST_ACK");
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(TAILQ_EMPTY(&tcp_active_pcbs), "pcb freed after last ACK");
	test_tcp_remove_all();
}

/* Closing with unread data resets the connection and frees the pcb at
   once, also outside any callback after input has come and gone (a stale
   "in input" mark used to defer the free to an input that never came). */
static void test_tcp_close_with_unread_data(void)
{
	struct test_tcp_info info;
	size_t before;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	app.hold = 1;
	test_conn_send(&c, TCP_ACK | TCP_PSH, "unread", 6);
	test_netif_drop_tx(&tn);
	before = unit_alloc_outstanding;
	TEST_ASSERT_EQ(tcp_close(app.pcb), ERR_OK, "close");
	app.pcb = NULL;
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && (info.flags & TCP_RST), "RST sent");
	TEST_ASSERT_EQ(unit_alloc_outstanding, before - 1, "pcb freed");
	test_tcp_remove_all();
}

static int sent_aborts;

static err_t close_on_sent(void *arg, struct tcp_pcb *pcb, u32_t len)
{
	(void)arg;
	(void)len;
	if (sent_aborts) {
		tcp_abort(pcb);
		return ERR_ABRT;
	}
	return tcp_close(pcb);
}

/* A sent callback that closes or aborts the connection: the data riding
   on the ACK never reaches the app and goes with the pcb. */
static void test_tcp_sent_callback_closes(void)
{
	struct test_tcp_info info;
	unsigned before;
	int rst;

	for (sent_aborts = 0; sent_aborts <= 1; sent_aborts++) {
		TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
		test_netif_drop_tx(&tn);
		before = harness_mbufs_in_use();
		TEST_ASSERT_EQ(tcp_write(app.pcb, "data", 4, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
		tcp_output(app.pcb);
		test_conn_drain_tx(&c, NULL);
		tcp_sent(app.pcb, close_on_sent);
		test_conn_send(&c, TCP_ACK | TCP_PSH, "x", 1);
		rst = 0;
		while (test_conn_pop_tx(&c, &info))
			rst |= info.flags & TCP_RST;
		TEST_ASSERT(rst, "RST sent");
		TEST_ASSERT(TAILQ_EMPTY(&tcp_active_pcbs), "pcb freed");
		TEST_ASSERT_EQ(app.recv_bytes, 0, "data not delivered");
		TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "received data freed");
		test_tcp_remove_all();
	}
}

static err_t reply_and_close(void *arg, struct tcp_pcb *pcb, struct rte_mbuf *p, err_t err)
{
	(void)arg;
	(void)err;
	if (p == NULL)
		return ERR_OK;
	tcp_recved(pcb, rte_pktmbuf_pkt_len(p));
	rte_pktmbuf_free(p);
	tcp_write(pcb, "ok", 2, TCP_WRITE_FLAG_COPY);
	return tcp_close(pcb);
}

/* The peer's FIN rides on the segment whose callback closes: the FIN took
   a sequence number nobody can tcp_recved(), which is not unread data, so
   the answer and our FIN go out instead of a RST. */
static void test_tcp_callback_closes_on_fin_segment(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *pcb;
	u32_t bytes;
	int rst, fins, sent_cb;

	for (sent_cb = 0; sent_cb <= 1; sent_cb++) {
		TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
		test_netif_drop_tx(&tn);
		if (sent_cb) {
			TEST_ASSERT_EQ(tcp_write(app.pcb, "data", 4, TCP_WRITE_FLAG_COPY), ERR_OK, "write");
			tcp_output(app.pcb);
			test_conn_drain_tx(&c, NULL);
			sent_aborts = 0;
			tcp_sent(app.pcb, close_on_sent);
			test_conn_send(&c, TCP_ACK | TCP_FIN, NULL, 0);
		} else {
			tcp_recv(app.pcb, reply_and_close);
			test_conn_send(&c, TCP_ACK | TCP_PSH | TCP_FIN, "GET", 3);
		}
		rst = fins = 0;
		bytes = 0;
		while (test_conn_pop_tx(&c, &info)) {
			rst |= info.flags & TCP_RST;
			fins += !!(info.flags & TCP_FIN);
			bytes += info.len;
			TEST_ASSERT_EQ(info.ack, c.seq, "the peer's FIN acked");
		}
		TEST_ASSERT(!rst, "no RST");
		TEST_ASSERT_EQ(bytes, sent_cb ? 0 : 2, "the answer sent");
		TEST_ASSERT_EQ(fins, 1, "then our FIN");
		pcb = TAILQ_FIRST(&tcp_active_pcbs);
		TEST_ASSERT(pcb != NULL && pcb->state == LAST_ACK, "LAST_ACK");
		test_tcp_remove_all();
	}
}

/* Closing a listener takes its half-open connections with it: the ACK that
   would have completed one is answered with a RST, and the accept function
   (whose argument the application may have freed) is never called. */
static void test_tcp_listener_closed_mid_handshake(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *lpcb;

	test_conn_reset(&c);
	lpcb = tcp_new();
	tcp_bind(lpcb, IP_ANY_TYPE, c.local_port);
	tcp_listen(lpcb);
	tcp_arg(lpcb, &app);
	tcp_accept(lpcb, test_app_accept);
	c.seq = 1000;
	test_conn_send(&c, TCP_SYN, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK");
	c.ack = info.seq + 1;
	TEST_ASSERT_EQ(tcp_close(lpcb), ERR_OK, "listener closed");
	TEST_ASSERT(TAILQ_EMPTY(&tcp_active_pcbs), "half-open connection gone");
	test_netif_drop_tx(&tn);
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.accepted, 0, "never accepted");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && (info.flags & TCP_RST), "RST for the ACK");
	test_tcp_remove_all();
}

/* The accept callback may be set before tcp_listen(); without one, a
   connection is reset once its handshake completes. */
static void test_tcp_listener_accept_callback(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *lpcb;

	test_conn_reset(&c);
	lpcb = tcp_new();
	tcp_bind(lpcb, IP_ANY_TYPE, c.local_port);
	tcp_arg(lpcb, &app);
	tcp_accept(lpcb, test_app_accept);
	tcp_listen(lpcb);
	c.seq = 1000;
	test_conn_send(&c, TCP_SYN, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK");
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.accepted, 1, "accepted");
	TEST_ASSERT(app.pcb != NULL && app.pcb->state == ESTABLISHED, "ESTABLISHED");
	tcp_abort(app.pcb);
	test_netif_drop_tx(&tn);

	tcp_accept(lpcb, NULL);
	c.seq = 2000;
	test_conn_send(&c, TCP_SYN, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK");
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && (info.flags & TCP_RST), "RST");
	TEST_ASSERT(TAILQ_EMPTY(&tcp_active_pcbs), "connection gone");
	TEST_ASSERT_EQ(app.accepted, 1, "not accepted");
	TEST_ASSERT(tcp_pcbs_sane(), "lists consistent");
	test_tcp_remove_all();
}

static void *accept_arg;
static struct tcp_pcb *accept_pcb;

static err_t accept_records(void *arg, struct tcp_pcb *pcb, err_t err)
{
	(void)err;
	accept_arg = arg;
	accept_pcb = pcb;
	return ERR_OK;
}

/* The listener's accept function and argument count as they are when the
   handshake completes, not as they were when the SYN came: set since,
   they serve the connections already half-open. */
static void test_tcp_accept_set_mid_handshake(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *lpcb;
	int marker, round;

	test_conn_reset(&c);
	lpcb = tcp_new();
	tcp_bind(lpcb, IP_ANY_TYPE, c.local_port);
	tcp_listen(lpcb);
	for (round = 0; round < 2; round++) {
		/* none yet, then another one with another argument */
		tcp_arg(lpcb, round ? &app : NULL);
		tcp_accept(lpcb, round ? test_app_accept : NULL);
		accept_arg = accept_pcb = NULL;
		c.seq = 1000 + 1000 * round;
		test_conn_send(&c, TCP_SYN, NULL, 0);
		TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK");
		c.ack = info.seq + 1;
		tcp_arg(lpcb, &marker);
		tcp_accept(lpcb, accept_records);
		test_conn_send(&c, TCP_ACK, NULL, 0);
		TEST_ASSERT(!test_conn_pop_tx(&c, &info), "no RST");
		TEST_ASSERT(accept_pcb != NULL && accept_pcb->state == ESTABLISHED,
			    "accepted by the function set since");
		TEST_ASSERT(accept_arg == &marker, "with the argument set since");
		TEST_ASSERT(accept_pcb->callback_arg == &marker, "which the connection starts with");
		TEST_ASSERT_EQ(app.accepted, 0, "not by the function of then");
		tcp_abort(accept_pcb);
		test_netif_drop_tx(&tn);
	}
	test_tcp_remove_all();
}

static int accept_keeps_recv;

static err_t close_on_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
	(void)arg;
	(void)err;
	app.pcb = pcb;
	if (!accept_keeps_recv)
		tcp_recv(pcb, NULL);
	return tcp_close(pcb);
}

/* The accept callback closes and the handshake ACK carries the peer's FIN:
   the FINs cross, so CLOSING.  CLOSE_WAIT would keep the pcb forever, or
   with the default recv callback send a second FIN. */
static void test_tcp_close_in_accept_then_fin(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *lpcb, *pcb;
	int fins;

	for (accept_keeps_recv = 0; accept_keeps_recv <= 1; accept_keeps_recv++) {
		test_conn_reset(&c);
		lpcb = tcp_new();
		tcp_bind(lpcb, IP_ANY_TYPE, c.local_port);
		tcp_listen(lpcb);
		tcp_accept(lpcb, close_on_accept);
		c.seq = 1000;
		test_conn_send(&c, TCP_SYN, NULL, 0);
		TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK");
		c.ack = info.seq + 1;
		test_conn_send(&c, TCP_ACK | TCP_FIN, NULL, 0);
		pcb = app.pcb;
		TEST_ASSERT(pcb != NULL, "accepted");
		TEST_ASSERT_EQ(pcb->state, CLOSING, "CLOSING");
		fins = 0;
		while (test_conn_pop_tx(&c, &info)) {
			if (info.flags & TCP_FIN) {
				fins++;
				c.ack = info.seq + 1;
			}
		}
		TEST_ASSERT_EQ(fins, 1, "one FIN");
		TEST_ASSERT_EQ(info.ack, c.seq, "peer FIN acked");
		test_conn_send(&c, TCP_ACK, NULL, 0);
		TEST_ASSERT(TAILQ_FIRST(&tcp_tw_pcbs) == pcb, "TIME_WAIT");
		TEST_ASSERT(TAILQ_EMPTY(&tcp_active_pcbs), "no active pcb");
		test_tcp_remove_all();
	}
}

static void test_tcp_rst_from_peer(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *pcb;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	pcb = app.pcb;

	/* RST outside the window is ignored */
	test_conn_send_raw(&c, c.seq - 10, c.ack, TCP_RST, c.wnd, NULL, 0);
	TEST_ASSERT_EQ(app.err_calls, 0, "bad RST ignored");
	TEST_ASSERT_EQ(pcb->state, ESTABLISHED, "still established");
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "no answer");

	/* in the window but not at rcv_nxt: a challenge ACK (RFC 5961 3.2) */
	test_conn_send_raw(&c, c.seq + 1, c.ack, TCP_RST, c.wnd, NULL, 0);
	TEST_ASSERT_EQ(app.err_calls, 0, "in-window RST ignored");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_ACK &&
		    info.ack == c.seq, "challenge ACK");

	test_conn_send(&c, TCP_RST, NULL, 0);
	TEST_ASSERT_EQ(app.err_calls, 1, "error callback on RST");
	TEST_ASSERT_EQ(app.last_err, ERR_RST, "ERR_RST");
	TEST_ASSERT(TAILQ_EMPTY(&tcp_active_pcbs), "pcb freed");
	test_tcp_remove_all();
}

/* 512 KB stack -> peer: write whenever the send buffer has room, the peer
   acks whatever was transmitted; no timers run, so no retransmission. */
static void test_tcp_bulk_send(void)
{
	static char buf[16384];
	const u32_t total = 512 * 1024;
	u32_t written = 0, bytes = 0;
	unsigned before;
	int rounds = 0;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	before = harness_mbufs_in_use();
	while (app.sent_bytes < total) {
		/* like an application: moderate writes, never more than the
		   send buffer takes */
		u32_t n = RTE_MIN(RTE_MIN(tcp_sndbuf(app.pcb), total - written), 16384U);

		if (n) {
			err_t err = tcp_write(app.pcb, buf, n, TCP_WRITE_FLAG_COPY);

			/* ERR_MEM: queue full, retry once ACKs drain it */
			TEST_ASSERT(err == ERR_OK || err == ERR_MEM, "write");
			if (err == ERR_OK)
				written += n;
		}
		tcp_output(app.pcb);
		test_conn_drain_tx(&c, &bytes);
		test_conn_send(&c, TCP_ACK, NULL, 0);
		TEST_ASSERT(++rounds < 10000, "progress");
	}
	TEST_ASSERT_EQ(bytes, total, "every byte transmitted exactly once");
	TEST_ASSERT_EQ(app.sent_bytes, total, "every byte acked");
	TEST_ASSERT(app.pcb->unacked == NULL && app.pcb->unsent == NULL, "queues empty");
	TEST_ASSERT_EQ(harness_mbufs_in_use(), before, "no mbuf leaked");
	test_tcp_remove_all();
}

/* 512 KB peer -> stack in MSS-sized segments; the app consumes as it
   goes, so the window never closes and everything is acked. */
static void test_tcp_bulk_receive(void)
{
	static char seg[DPIP_TCP_MSS];
	const u32_t total = 512 * 1024;
	u32_t sent = 0, acked = 0;
	struct test_tcp_info info;
	int segs = 0;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	while (sent < total) {
		u16_t n = (u16_t)RTE_MIN((u32_t)sizeof(seg), total - sent);

		test_conn_send(&c, TCP_ACK | TCP_PSH, seg, n);
		sent += n;
		if (++segs % 64 == 0) {
			while (test_conn_pop_tx(&c, &info))
				acked = info.ack;
		}
	}
	tcp_fasttmr();			/* flush a pending delayed ACK */
	while (test_conn_pop_tx(&c, &info))
		acked = info.ack;
	TEST_ASSERT_EQ(acked, c.seq, "everything acked");
	TEST_ASSERT_EQ(app.recv_bytes, total, "everything delivered");
	TEST_ASSERT_EQ(app.pcb->rcv_wnd, TCP_WND_MAX(app.pcb), "window fully open");
	test_tcp_remove_all();
}

static const char *suite_peer;

/* A connection attempt keeps trying for at least three minutes, with
   exponential backoff (RFC 9293 MUST-23). */
static void test_tcp_connect_retries_three_minutes(void)
{
	struct tcp_pcb *pcb;
	struct test_tcp_info info;
	int ticks = 0, syns = 0;

	test_conn_reset(&c);
	pcb = tcp_new_ip_type(IP_GET_TYPE(&c.peer_ip));
	test_app_attach(&app, pcb);
	TEST_ASSERT_EQ(tcp_connect(pcb, &c.peer_ip, 80, app_connected), ERR_OK, "connect");
	while (app.err_calls == 0 && ticks < 2000) {
		tcp_slowtmr();
		ticks++;
	}
	while (test_conn_pop_tx(&c, &info))
		syns += (info.flags & TCP_SYN) != 0;
	TEST_ASSERT_EQ(app.err_calls, 1, "given up");
	TEST_ASSERT_EQ(app.last_err, ERR_ABRT, "as an abort");
	TEST_ASSERT_EQ(syns, TCP_SYNMAXRTX + 1, "SYN and its retransmissions");
	TEST_ASSERT(ticks * TCP_SLOW_INTERVAL >= 180 * 1000, "at least three minutes");
}

/* The handshake's resends spend none of the data's retries, nor back off
   its first RTO (as Linux). */
static void handshake_rto_data(void)
{
	struct test_tcp_info info;
	int ticks, rtx = 0, first = 0;

	TEST_ASSERT_EQ(app.pcb->nrtx, 0, "no retry spent");
	test_netif_drop_tx(&tn);
	tcp_write(app.pcb, "x", 1, TCP_WRITE_FLAG_COPY);
	tcp_output(app.pcb);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.len == 1, "data sent");
	for (ticks = 1; ticks < 10000 && app.pcb != NULL; ticks++) {
		tcp_slowtmr();
		while (test_conn_pop_tx(&c, &info))
			if (info.len == 1 && rtx++ == 0)
				first = ticks;
	}
	TEST_ASSERT(app.pcb == NULL, "given up");
	TEST_ASSERT_EQ(first, DPIP_TCP_RTO_TIME / TCP_SLOW_INTERVAL, "first RTO not backed off");
	TEST_ASSERT_EQ(rtx, TCP_MAXRTX, "every retry");
}

/* A lost SYN or SYN|ACK leaves ssthresh alone: the connection begins in
   slow start, from one segment once more than one was resent (RFC 6928 2,
   as Linux). */
static void handshake_rto(int resends)
{
	struct tcp_pcb *pcb, *lpcb;
	struct test_tcp_info info;
	int i, ticks;

	test_conn_reset(&c);
	pcb = tcp_new_ip_type(IP_GET_TYPE(&c.peer_ip));
	test_app_attach(&app, pcb);
	tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT);
	TEST_ASSERT_EQ(tcp_connect(pcb, &c.peer_ip, PEER_PORT, app_connected), ERR_OK, "connect");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_SYN, "SYN");
	for (i = 0; i < resends; i++) {
		for (ticks = 0; ticks < 300 && !test_conn_pop_tx(&c, &info); ticks++)
			tcp_slowtmr();
		TEST_ASSERT(ticks < 300 && info.flags == TCP_SYN, "SYN resent");
	}
	c.seq = 7000;
	c.ack = pcb->snd_nxt;
	test_conn_send(&c, TCP_SYN | TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(pcb->state, ESTABLISHED, "established");
	TEST_ASSERT_EQ(pcb->ssthresh, TCP_SND_BUF, "ssthresh untouched");
	TEST_ASSERT(!(pcb->flags & TF_RTO), "the SYN's timeout over");
	TEST_ASSERT(pcb->hystart.state != 2, "initial slow start");
	TEST_ASSERT_EQ(pcb->cwnd, resends > 1 ? pcb->mss : TCP_INIT_CWND_SEGS * pcb->mss,
		       "initial window");
	handshake_rto_data();
	test_tcp_remove_all();

	test_conn_reset(&c);
	lpcb = tcp_new_ip_type(IP_GET_TYPE(&c.peer_ip));
	tcp_bind(lpcb, IP_ANY_TYPE, LOCAL_PORT);
	tcp_listen(lpcb);
	tcp_cc_register(&fixed_cc);	/* ERR_VAL once registered */
	TEST_ASSERT_EQ(tcp_set_congestion_control(lpcb, "test-fixed"), ERR_OK, "counting cc");
	fixed_recovery_ends = 0;
	tcp_arg(lpcb, &app);
	tcp_accept(lpcb, test_app_accept);
	c.seq = 1000;
	c.ack = 0;
	test_conn_send(&c, TCP_SYN, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN|ACK");
	for (i = 0; i < resends; i++) {
		for (ticks = 0; ticks < 300 && !test_conn_pop_tx(&c, &info); ticks++)
			tcp_slowtmr();
		TEST_ASSERT(ticks < 300 && info.flags == (TCP_SYN | TCP_ACK), "SYN|ACK resent");
	}
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(app.pcb != NULL && app.pcb->state == ESTABLISHED, "accepted");
	TEST_ASSERT_EQ(fixed_recovery_ends, 0, "no recovery to end");
	TEST_ASSERT_EQ(app.pcb->ssthresh, TCP_SND_BUF, "ssthresh untouched");
	TEST_ASSERT(app.pcb->hystart.state != 2, "initial slow start");
	TEST_ASSERT_EQ(app.pcb->cwnd,
		       resends > 1 ? app.pcb->mss : TCP_INIT_CWND_SEGS * app.pcb->mss,
		       "initial window");
	handshake_rto_data();
	test_tcp_remove_all();
}

static void test_tcp_handshake_rto_keeps_slow_start(void)
{
	handshake_rto(1);
	handshake_rto(2);
}

/* The handshake gives the first RTT sample on both sides, so that the
   first flight's RTO and probe timeout are not the 3 s default: the
   SYN|ACK's ACK on a passive open, the SYN's round trip on an active one
   -- which took none.  Not from a SYN that was resent (Karn). */
static void test_tcp_handshake_rtt_sample(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *pcb;
	int resent, ticks;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "passive open");
	TEST_ASSERT(app.pcb->srtt_us != 0, "passive: sampled");
	test_tcp_remove_all();

	for (resent = 0; resent < 2; resent++) {
		test_conn_reset(&c);
		pcb = tcp_new_ip_type(IP_GET_TYPE(&c.peer_ip));
		test_app_attach(&app, pcb);
		tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT);
		TEST_ASSERT_EQ(tcp_connect(pcb, &c.peer_ip, PEER_PORT, app_connected),
			       ERR_OK, "connect");
		TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_SYN, "SYN");
		if (resent) {
			for (ticks = 0; ticks < 300 && !test_conn_pop_tx(&c, &info); ticks++)
				tcp_slowtmr();
			TEST_ASSERT(ticks < 300 && info.flags == TCP_SYN, "SYN resent");
		}
		c.seq = 7000;
		c.ack = pcb->snd_nxt;
		test_conn_send(&c, TCP_SYN | TCP_ACK, NULL, 0);
		TEST_ASSERT_EQ(pcb->state, ESTABLISHED, "established");
		if (resent) {
			TEST_ASSERT_EQ(pcb->srtt_us, 0, "active, SYN resent: no sample");
			TEST_ASSERT_EQ(pcb->rto, DPIP_TCP_RTO_TIME / TCP_SLOW_INTERVAL,
				       "the default RTO");
		} else {
			TEST_ASSERT(pcb->srtt_us != 0, "active: sampled");
			TEST_ASSERT(pcb->rto < DPIP_TCP_RTO_TIME / TCP_SLOW_INTERVAL,
				    "the RTO is the path's");
		}
		test_tcp_remove_all();
	}
}

static void simultaneous_open(tcp_connected_fn connected)
{
	struct tcp_pcb *pcb;
	struct test_tcp_info info;
	u32_t iss;

	test_conn_reset(&c);
	pcb = tcp_new_ip_type(IP_GET_TYPE(&c.peer_ip));
	test_app_attach(&app, pcb);
	tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT);
	TEST_ASSERT_EQ(tcp_connect(pcb, &c.peer_ip, PEER_PORT, connected), ERR_OK, "connect");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_SYN, "our SYN");
	iss = info.seq;

	c.seq = 5000;
	test_conn_send_raw(&c, c.seq, 0, TCP_SYN, c.wnd, NULL, 0);	/* the peer's SYN */
	TEST_ASSERT(test_conn_pop_tx(&c, &info), "answered");
	TEST_ASSERT_EQ(info.flags, TCP_SYN | TCP_ACK, "with SYN|ACK");
	TEST_ASSERT_EQ(info.seq, iss, "same ISN");
	TEST_ASSERT_EQ(info.ack, 5001, "acknowledging the peer's SYN");
	TEST_ASSERT_EQ(pcb->state, SYN_RCVD, "SYN-RECEIVED");

	c.seq = 5004;
	c.ack = iss + 1;
	test_conn_send_raw(&c, 5000, c.ack, TCP_SYN | TCP_ACK, c.wnd, "abc", 3);	/* the peer's SYN|ACK */
	TEST_ASSERT_EQ(pcb->state, ESTABLISHED, "established");
	TEST_ASSERT_EQ(app.connected, connected != NULL, "connected callback");
	TEST_ASSERT(app.recv_bytes == 3 && app.recv_buf[0] == 'a', "data on the SYN|ACK, whole");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.ack == 5004, "acked at once");
	test_netif_drop_tx(&tn);
	test_conn_send(&c, TCP_ACK | TCP_PSH, "hi", 2);
	TEST_ASSERT_EQ(app.recv_bytes, 5, "data flows");
	TEST_ASSERT_EQ(app.err_calls, 0, "no error");
	TEST_ASSERT(tcp_pcbs_sane(), "lists consistent");
	test_tcp_remove_all();
}

/* Both ends open at once (RFC 9293 3.10.7.3): a SYN while we are in
   SYN-SENT is answered with SYN|ACK, and the peer's SYN|ACK completes it,
   with or without a connected callback; data on it starts after its SYN. */
static void test_tcp_simultaneous_open(void)
{
	simultaneous_open(app_connected);
	simultaneous_open(NULL);
}

/* A simultaneous open takes the send window from the peer's SYN, as any
   open does: with snd_wl1 left at 0 and the peer's ISN in the upper half
   of the sequence space, no later segment ever updated the window.  The
   SYN|ACK that completes it is a SYN too: its window is not scaled (RFC
   7323 2.2). */
static void test_tcp_simultaneous_open_window(void)
{
	static const u8_t opts[] = { 2, 4, 0x05, 0xb4, 1, 3, 3, 7 };	/* MSS, NOP, WS 7 */
	struct tcp_pcb *pcb;
	struct test_tcp_info info;
	char buf[100] = { 0 };
	int ticks, probes = 0;
	u32_t iss;

	test_conn_reset(&c);
	pcb = tcp_new_ip_type(IP_GET_TYPE(&c.peer_ip));
	test_app_attach(&app, pcb);
	tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT);
	TEST_ASSERT_EQ(tcp_connect(pcb, &c.peer_ip, PEER_PORT, app_connected), ERR_OK, "connect");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_SYN, "our SYN");
	iss = info.seq;

	c.seq = 0x90000000;
	c.ack = 0;
	c.wnd = 3000;
	send_with_options(TCP_SYN, opts, sizeof(opts));
	TEST_ASSERT_EQ(pcb->state, SYN_RCVD, "SYN-RECEIVED");
	TEST_ASSERT_EQ(pcb->snd_wnd, 3000, "the SYN's window");
	c.ack = iss + 1;
	c.wnd = 2000;
	send_with_options(TCP_SYN | TCP_ACK, opts, sizeof(opts));
	TEST_ASSERT_EQ(pcb->state, ESTABLISHED, "established");
	TEST_ASSERT_EQ(pcb->snd_wnd, 2000, "the SYN|ACK's window, not scaled");
	TEST_ASSERT_EQ(pcb->snd_wnd_max, 3000, "largest window seen");
	c.seq++;
	c.wnd = 1000;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(pcb->snd_wnd, 1000 << 7, "scaled from then on");
	c.wnd = 0;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(pcb->snd_wnd, 0, "a closed window seen");
	c.wnd = 65535;

	test_netif_drop_tx(&tn);
	tcp_write(pcb, buf, sizeof(buf), TCP_WRITE_FLAG_COPY);
	tcp_output(pcb);
	TEST_ASSERT(!test_conn_pop_tx(&c, &info), "nothing sent into it");
	for (ticks = 0; ticks < 40 && probes == 0; ticks++) {
		tcp_slowtmr();
		while (test_conn_pop_tx(&c, &info))
			probes += info.len == 1;
	}
	TEST_ASSERT_EQ(probes, 1, "probed");
	test_tcp_remove_all();
}

/* At most TCP_SYN_RCVD_MAX half-open connections, whatever the memory. */
static void test_tcp_half_open_limit(void)
{
	struct tcp_pcb *lpcb = test_conn_open_passive(&c), *pcb;
	unsigned half_open = 0, oldest = 0;
	int i;

	TEST_ASSERT(lpcb != NULL, "established connection");
	tn.capture = 0;
	for (i = 0; i < TCP_SYN_RCVD_MAX + 50; i++)
		test_ip_input(&tn, test_tcp_segment(&c.peer_ip, 10000 + i, c.local_ip, LOCAL_PORT,
						    7 * i, 0, TCP_SYN, 65535, NULL, 0));
	tn.capture = 1;
	TAILQ_FOREACH(pcb, &tcp_active_pcbs, next)
		if (pcb->state == SYN_RCVD) {
			half_open++;
			oldest += pcb->remote_port < 10050;
		}
	TEST_ASSERT_EQ(half_open, TCP_SYN_RCVD_MAX, "at most the limit");
	TEST_ASSERT_EQ(oldest, 0, "the 50 oldest recycled");
	TEST_ASSERT(tcp_pcbs_sane(), "count agrees with the list");
	test_conn_send(&c, TCP_ACK | TCP_PSH, "still", 5);
	TEST_ASSERT_EQ(app.recv_bytes, 5, "established one still served");
	test_tcp_remove_all();
	TEST_ASSERT(tcp_pcbs_sane(), "count back to zero");
}

/* No connections to broadcast or multicast (RFC 9293 MUST-46); the send
   MSS starts at 536 over IPv4, 1220 over IPv6 (MUST-15). */
static void test_tcp_connect_rules(void)
{
	struct tcp_pcb *pcb = tcp_new_ip_type(IP_GET_TYPE(&c.peer_ip));
	ip_addr_t group;

	test_conn_reset(&c);
	test_ipaddr(&group, IP_IS_V6(&c.peer_ip) ? "ff02::1" : "192.168.3.255");
	TEST_ASSERT_EQ(tcp_connect(pcb, &group, 80, NULL), ERR_VAL, "refused");
	TEST_ASSERT_EQ(tcp_connect(pcb, &c.peer_ip, 80, NULL), ERR_OK, "connect");
	TEST_ASSERT_EQ(pcb->mss, IP_IS_V6(&c.peer_ip) ? 1220 : 536, "initial send MSS");
	tcp_abort(pcb);

	pcb = tcp_new();
	test_ipaddr(&group, IP_IS_V6(&c.peer_ip) ? "192.168.3.1" : "fc00:3::1");
	TEST_ASSERT_EQ(tcp_bind(pcb, &group, 0), ERR_OK, "bind other family");
	TEST_ASSERT_EQ(tcp_connect(pcb, &c.peer_ip, 80, NULL), ERR_VAL, "family mismatch refused");
	tcp_close(pcb);
	test_netif_drop_tx(&tn);
}

/* SO_REUSEADDR lets two pcbs bind one address and port, but not connect
   on one 4-tuple; the pcb keeps the peer's zone, the caller's may lack it. */
static void test_tcp_reuseaddr_connect(void)
{
	struct tcp_pcb *a = tcp_new_ip_type(IPADDR_TYPE_V6);
	struct tcp_pcb *b = tcp_new_ip_type(IPADDR_TYPE_V6);
	ip_addr_t ll, peer;
	err_t first, second;
	s8_t idx;

	test_conn_reset(&c);
	test_ipaddr(&ll, "fe80::1");
	test_ipaddr(&peer, "fe80::2");
	netif_add_ip6_address(&tn.netif, ip_2_ip6(&ll), &idx);
	ip_set_option(a, SOF_REUSEADDR);
	ip_set_option(b, SOF_REUSEADDR);
	TEST_ASSERT_EQ(tcp_bind(a, &ll, LOCAL_PORT), ERR_OK, "bind");
	TEST_ASSERT_EQ(tcp_bind(b, &ll, LOCAL_PORT), ERR_OK, "bind the same");
	first = tcp_connect(a, &peer, PEER_PORT, NULL);
	second = tcp_connect(b, &peer, PEER_PORT, NULL);
	tcp_abort(a);
	tcp_abort(b);
	netif_ip6_addr_set_state(&tn.netif, idx, IP6_ADDR_INVALID);
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(first, ERR_OK, "connect");
	TEST_ASSERT_EQ(second, ERR_USE, "the same 4-tuple refused");
}

/* Port 0 takes every ephemeral port once, fails past the last and finds
   a freed one; after the rest of the suite, so a leaked port shows. */
static void test_tcp_ephemeral_ports(void)
{
	enum { N = 0xffff - 0xc000 };
	static struct tcp_pcb *pcbs[N];
	static u8_t seen[N];
	struct tcp_pcb *extra = tcp_new();
	unsigned bad = 0;
	err_t full, full_conn, again;
	u16_t freed, got;
	int i, kept_any;

	test_conn_reset(&c);
	memset(seen, 0, sizeof(seen));
	for (i = 0; i < N; i++) {
		pcbs[i] = tcp_new();
		if (pcbs[i] == NULL || tcp_bind(pcbs[i], IP_ANY_TYPE, 0) != ERR_OK ||
		    pcbs[i]->local_port < 0xc000 || pcbs[i]->local_port == 0xffff ||
		    seen[pcbs[i]->local_port - 0xc000]++)
			bad++;
	}
	full = tcp_bind(extra, IP_ANY_TYPE, 0);
	full_conn = tcp_connect(extra, &c.peer_ip, 80, NULL);
	kept_any = ip_addr_isany(&extra->local_ip);
	freed = pcbs[N / 2]->local_port;
	tcp_close(pcbs[N / 2]);
	pcbs[N / 2] = extra;
	again = tcp_bind(extra, IP_ANY_TYPE, 0);
	got = extra->local_port;
	for (i = 0; i < N; i++)
		tcp_close(pcbs[i]);
	TEST_ASSERT_EQ(bad, 0, "each pcb its own ephemeral port");
	TEST_ASSERT_EQ(full, ERR_BUF, "none left");
	TEST_ASSERT_EQ(full_conn, ERR_BUF, "connect: none left");
	TEST_ASSERT(kept_any, "a failed connect leaves the pcb unbound");
	TEST_ASSERT_EQ(again, ERR_OK, "a freed port");
	TEST_ASSERT_EQ(got, freed, "is the one taken");
}

/* Stack-only cost, no driver and no kernel: 64 MB each way through the
   simulated peer, recorded in the log (stderr).  The peer negotiates what
   a real one does (MSS 1460, SACK, window scaling) and acknowledges two
   segments at a time, a send buffer behind: the queues are as long as
   they get. */
static void test_tcp_throughput(void)
{
	static const u8_t opts[] = { 2, 4, 0x05, 0xb4, 4, 2, 1, 1, 1, 3, 3, 7 };
	static char buf[65536], seg[DPIP_TCP_MSS];
	const u32_t total = 64U * 1024 * 1024;
	u32_t written = 0, acked = 0, sent = 0, calls0, segs, una, flight_max = 0;
	uint64_t t0, hz = rte_get_timer_hz();
	double send_secs, recv_secs;

	TEST_ASSERT(accept_with_options(opts, sizeof(opts), 0), "open");
	c.wnd = 16000;		/* x 128: 2 MB, more than the send buffer */
	test_netif_drop_tx(&tn);
	tn.capture = 0;		/* count transmissions, do not copy them */
	calls0 = tn.tx_calls;
	una = c.ack;

	t0 = rte_get_timer_cycles();
	while (acked < total) {
		u32_t n = RTE_MIN(RTE_MIN(tcp_sndbuf(app.pcb), total - written),
				  (u32_t)sizeof(buf)), flight;

		/* whole segments, as the peer acknowledges them */
		if (written + n < total)
			n -= n % app.pcb->mss;
		if (n && tcp_write(app.pcb, buf, n, TCP_WRITE_FLAG_COPY) == ERR_OK)
			written += n;
		tcp_output(app.pcb);
		flight = app.pcb->snd_nxt - una;
		TEST_ASSERT(flight != 0, "progress");
		flight_max = RTE_MAX(flight_max, flight);
		n = RTE_MIN(2U * app.pcb->mss, flight);
		una += n;
		acked += n;
		c.ack = una;
		test_conn_send(&c, TCP_ACK, NULL, 0);
	}
	send_secs = (double)(rte_get_timer_cycles() - t0) / hz;
	segs = tn.tx_calls - calls0;
	TEST_ASSERT_EQ(app.sent_bytes, total, "everything acknowledged");
	TEST_ASSERT(flight_max >= TCP_SND_BUF / 2, "the window was used");
	TEST_ASSERT(segs <= total / app.pcb->mss + total / sizeof(buf) + 1,
		    "in whole segments");

	t0 = rte_get_timer_cycles();
	while (sent < total) {
		u16_t n = (u16_t)RTE_MIN((u32_t)sizeof(seg), total - sent);

		test_conn_send(&c, TCP_ACK | TCP_PSH, seg, n);
		sent += n;
	}
	recv_secs = (double)(rte_get_timer_cycles() - t0) / hz;
	TEST_ASSERT_EQ(app.recv_bytes, total, "everything delivered");

	fprintf(stderr, "throughput (stack only, %s): send %.0f MB/s in %u segments, "
		"up to %u KB in flight, receive %.0f MB/s\n",
		suite_peer, total / send_secs / 1048576, segs,
		flight_max / 1024, total / recv_secs / 1048576);
	tn.capture = 1;
	test_tcp_remove_all();
}

/* Hundreds of connections on one listener: segments reach the right pcb
   (lookup by 4-tuple), through closes and TIME-WAIT. */
#undef app
static void test_tcp_many_connections(void)
{
	enum { N = 300 };
	static struct test_conn conns[N];
	struct tcp_pcb *lpcb;
	struct test_tcp_info info;
	unsigned active = 0;
	struct tcp_pcb *pcb;
	int i;

	lpcb = test_conn_open_passive(&c);
	TEST_ASSERT(lpcb != NULL, "listener");
	for (i = 0; i < N; i++) {
		test_conn_init(&conns[i], &tn, suite_peer, 50000 + i, LOCAL_PORT);
		TEST_ASSERT(test_conn_accept(&conns[i], lpcb), "accept");
	}
	TAILQ_FOREACH(pcb, &tcp_active_pcbs, next)
		active++;
	TEST_ASSERT_EQ(active, N + 1, "all connections active");

	/* data lands on its own connection only */
	for (i = 0; i < N; i += 37) {
		test_conn_send(&conns[i], TCP_ACK | TCP_PSH, "hi", 2);
		test_netif_drop_tx(&tn);
		TEST_ASSERT_EQ(conns[i].app.recv_bytes, 2, "delivered");
		TEST_ASSERT_EQ(conns[(i + 1) % N].app.recv_bytes, 0, "neighbour untouched");
	}

	/* every other peer closes: those go to TIME-WAIT via our FIN/ACK,
	   the rest keep working */
	for (i = 0; i < N; i += 2) {
		test_conn_send(&conns[i], TCP_FIN | TCP_ACK, NULL, 0);
		tcp_close(conns[i].app.pcb);
		TEST_ASSERT(test_conn_pop_tx(&conns[i], &info), "our FIN");
		while (!(info.flags & TCP_FIN))
			TEST_ASSERT(test_conn_pop_tx(&conns[i], &info), "our FIN");
		conns[i].ack = info.seq + 1;
		test_conn_send(&conns[i], TCP_ACK, NULL, 0);
	}
	TEST_ASSERT(tcp_pcbs_sane(), "lists and lookup tables agree");
	for (i = 1; i < N; i += 2) {
		u32_t got = conns[i].app.recv_bytes;

		test_conn_send(&conns[i], TCP_ACK | TCP_PSH, "again", 5);
		test_netif_drop_tx(&tn);
		TEST_ASSERT_EQ(conns[i].app.recv_bytes, got + 5, "open connection still served");
	}
	/* a segment for a closed connection answers from TIME-WAIT, not
	   from the listener (no new connection) */
	{
		u32_t got = conns[0].app.recv_bytes;

		test_conn_send(&conns[0], TCP_ACK | TCP_PSH, "late", 4);
		TEST_ASSERT_EQ(conns[0].app.recv_bytes, got, "closed connection takes no data");
	}
	test_netif_drop_tx(&tn);
	active = 0;
	TAILQ_FOREACH(pcb, &tcp_active_pcbs, next)
		active++;
	TEST_ASSERT_EQ(active, N / 2 + 1, "half remain active");
	test_tcp_remove_all();
	TEST_ASSERT(tcp_pcbs_sane(), "tables empty with the lists");
}
#define app (c.app)

/* Out of control blocks, a new SYN recycles the oldest half-open
   connection; an established one is never sacrificed. */
static void test_tcp_half_open_recycled(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *lpcb = test_conn_open_passive(&c), *pcb;
	int half_open = 0, synacks = 0, i;

	TEST_ASSERT(lpcb != NULL, "established connection");
	test_netif_drop_tx(&tn);
	/* room for three half-open connections (pcb + SYN|ACK segment each) */
	unit_alloc_limit = unit_alloc_outstanding + 6;
	for (i = 0; i < 5; i++)
		test_ip_input(&tn, test_tcp_segment(&c.peer_ip, 50000 + i, c.local_ip, LOCAL_PORT,
						    100 * i, 0, TCP_SYN, 65535, NULL, 0));
	unit_alloc_limit = 0;
	while (test_conn_pop_tx(&c, &info))
		synacks += (info.flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK);
	TEST_ASSERT_EQ(synacks, 5, "every SYN was answered");
	TAILQ_FOREACH(pcb, &tcp_active_pcbs, next)
		half_open += pcb->state == SYN_RCVD;
	TEST_ASSERT_EQ(half_open, 3, "the two oldest half-open connections were recycled");
	TEST_ASSERT(app.pcb != NULL && app.pcb->state == ESTABLISHED, "established one untouched");

	/* one block free: the pcb fits, its SYN|ACK segment does not */
	unit_alloc_limit = unit_alloc_outstanding + 1;
	test_ip_input(&tn, test_tcp_segment(&c.peer_ip, 50009, c.local_ip, LOCAL_PORT,
					    900, 0, TCP_SYN, 65535, NULL, 0));
	unit_alloc_limit = 0;
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && (info.flags & TCP_SYN), "answered after recycling");
	half_open = 0;
	TAILQ_FOREACH(pcb, &tcp_active_pcbs, next)
		half_open += pcb->state == SYN_RCVD;
	TEST_ASSERT_EQ(half_open, 3, "still three half-open");
	test_conn_send(&c, TCP_ACK | TCP_PSH, "still", 5);
	TEST_ASSERT_EQ(app.recv_bytes, 5, "and still served");
	test_tcp_remove_all();
}

/* Out of control blocks, tcp_new() recycles a TIME-WAIT connection. */
static void test_tcp_timewait_recycled(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *pcb;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	TEST_ASSERT_EQ(tcp_close(app.pcb), ERR_OK, "close");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && (info.flags & TCP_FIN), "FIN sent");
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_FIN | TCP_ACK, NULL, 0);
	TEST_ASSERT(!TAILQ_EMPTY(&tcp_tw_pcbs), "TIME_WAIT");
	unit_alloc_limit = unit_alloc_outstanding;
	pcb = tcp_new();
	unit_alloc_limit = 0;
	TEST_ASSERT(pcb != NULL, "a pcb at the cap");
	TEST_ASSERT(TAILQ_EMPTY(&tcp_tw_pcbs), "the TIME-WAIT one recycled");
	tcp_close(pcb);
	test_tcp_remove_all();
}

/* Shut for sending only and the FINs exchanged: in TIME-WAIT, and still
   the application's. */
#undef app
static int timewait_half_closed(struct test_conn *tc)
{
	struct test_tcp_info info;
	struct tcp_pcb *pcb = tc->app.pcb;

	test_netif_drop_tx(tc->tn);
	if (tcp_shutdown(pcb, 0, 1) != ERR_OK ||
	    !test_conn_pop_tx(tc, &info) || !(info.flags & TCP_FIN))
		return 0;
	tc->ack = info.seq + 1;
	test_conn_send(tc, TCP_FIN | TCP_ACK, NULL, 0);
	test_netif_drop_tx(tc->tn);
	return pcb->state == TIME_WAIT && tc->app.closed == 1 && tc->app.err_calls == 0;
}

/* The stack frees such a pcb after 2 MSL, for a SYN that reopens the
   connection or for a control block: the err callback says so (ERR_CLSD),
   as when LAST-ACK completes.  Not once the application has closed it. */
static void test_tcp_timewait_owner_told(void)
{
	enum { TIMER, REOPEN, RECYCLE, CLOSED, CASES };
	struct test_tcp_info info;
	struct tcp_pcb *pcb;
	unsigned ticks;
	int how;

	for (how = 0; how < CASES; how++) {
		TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
		TEST_ASSERT(timewait_half_closed(&c), "TIME_WAIT");
		switch (how) {
		case REOPEN:
			test_conn_send_raw(&c, c.seq + 100000, 0, TCP_SYN, c.wnd, NULL, 0);
			TEST_ASSERT(test_conn_pop_tx(&c, &info) &&
				    info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK");
			break;
		case RECYCLE:
			unit_alloc_limit = unit_alloc_outstanding;
			pcb = tcp_new();
			unit_alloc_limit = 0;
			TEST_ASSERT(pcb != NULL, "a pcb at the cap");
			tcp_close(pcb);
			break;
		case CLOSED:
			TEST_ASSERT_EQ(tcp_close(c.app.pcb), ERR_OK, "close");
			/* FALLTHROUGH */
		default:
			for (ticks = 0; ticks <= 2 * TCP_MSL / TCP_SLOW_INTERVAL; ticks++)
				tcp_slowtmr();
		}
		TEST_ASSERT(TAILQ_EMPTY(&tcp_tw_pcbs), "freed");
		TEST_ASSERT_EQ(c.app.err_calls, how != CLOSED, "the owner told, once");
		if (how != CLOSED)
			TEST_ASSERT_EQ(c.app.last_err, ERR_CLSD, "ERR_CLSD");
		test_tcp_remove_all();
	}
}

/* That callback may end other connections (a proxy's other leg): the one
   the timer's walk would visit next. */
static void test_tcp_timewait_err_aborts_next(void)
{
	static struct test_conn c2;
	struct abort_other ao = { 0 };
	struct tcp_pcb *lpcb;
	unsigned ticks;

	lpcb = test_conn_open_passive(&c);
	TEST_ASSERT(lpcb != NULL, "open");
	test_conn_init(&c2, &tn, suite_peer, PEER_PORT + 1, LOCAL_PORT);
	TEST_ASSERT(test_conn_accept(&c2, lpcb), "a second connection");
	TEST_ASSERT(timewait_half_closed(&c) && timewait_half_closed(&c2), "both in TIME_WAIT");
	ao.other = c2.app.pcb;
	tcp_arg(c.app.pcb, &ao);
	tcp_err(c.app.pcb, abort_other_err);
	for (ticks = 0; ticks <= 2 * TCP_MSL / TCP_SLOW_INTERVAL; ticks++)
		tcp_slowtmr();
	TEST_ASSERT(TAILQ_EMPTY(&tcp_tw_pcbs), "both freed");
	TEST_ASSERT_EQ(ao.err_calls, 1, "the first told");
	TEST_ASSERT_EQ(ao.last_err, ERR_CLSD, "ERR_CLSD");
	TEST_ASSERT_EQ(c2.app.err_calls, 1, "the second, aborted by it, too");
	test_tcp_remove_all();
}

/* A SYN that finds no control block recycles a connection, whose err
   callback may close the very listener the SYN is being handled for (an
   application that tears down on an error): by tcp_new() for the pcb, a
   TIME-WAIT one the application still holds; for the SYN|ACK's segment,
   a half-open active open, and the new pcb goes with the listener. */
static void test_tcp_listener_closed_under_syn(void)
{
	static struct test_conn c2, c3;
	struct abort_other ao;
	struct tcp_pcb *lpcb, *pcb;
	int how;

	for (how = 0; how < 2; how++) {
		lpcb = test_conn_open_passive(&c);
		TEST_ASSERT(lpcb != NULL, "open");
		test_conn_init(&c2, &tn, suite_peer, PEER_PORT + 1, LOCAL_PORT);
		ao = (struct abort_other){ .other = lpcb };
		if (how == 0) {
			TEST_ASSERT(timewait_half_closed(&c), "TIME_WAIT");
			pcb = c.app.pcb;
		} else {
			test_conn_init(&c3, &tn, suite_peer, PEER_PORT + 2, LOCAL_PORT + 1);
			pcb = tcp_new_ip_type(IP_GET_TYPE(&c3.peer_ip));
			tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT + 1);
			TEST_ASSERT_EQ(tcp_connect(pcb, &c3.peer_ip, PEER_PORT + 2, NULL),
				       ERR_OK, "connect");
			test_conn_send_raw(&c3, 5000, 0, TCP_SYN, c3.wnd, NULL, 0);
			TEST_ASSERT_EQ(pcb->state, SYN_RCVD, "simultaneous open, half-open");
		}
		tcp_arg(pcb, &ao);
		tcp_err(pcb, abort_other_err);
		test_netif_drop_tx(&tn);

		unit_alloc_limit = unit_alloc_outstanding + how;
		test_conn_send_raw(&c2, 1000, 0, TCP_SYN, c2.wnd, NULL, 0);
		unit_alloc_limit = 0;
		TEST_ASSERT_EQ(ao.err_calls, 1, "one recycled, its owner told");
		TEST_ASSERT_EQ(ao.last_err, how == 0 ? ERR_CLSD : ERR_ABRT, "as it ended");
		TEST_ASSERT(TAILQ_EMPTY(&tcp_listen_pcbs), "which closed the listener");
		TEST_ASSERT_EQ(tcp_half_open, 0, "nothing left half-open");
		TEST_ASSERT(tcp_pcbs_sane(), "lists consistent");
		test_tcp_remove_all();
	}
}

/* Copies of the SYN in SYN-RECEIVED draw the SYN|ACK again, once per
   timeout, and spend none of its retries: TCP_SYNMAXRTX of them ended
   the handshake, and each lengthened its timeout. */
static void test_tcp_syn_rcvd_dup_syns(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *lpcb, *pcb;
	int i, synacks = 0;
	u32_t iss;

	test_conn_reset(&c);
	lpcb = tcp_new();
	tcp_bind(lpcb, IP_ANY_TYPE, c.local_port);
	tcp_listen(lpcb);
	tcp_arg(lpcb, &c.app);
	tcp_accept(lpcb, test_app_accept);
	c.seq = 1000;
	c.ack = 0;
	test_conn_send_raw(&c, c.seq, 0, TCP_SYN, c.wnd, NULL, 0);
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == (TCP_SYN | TCP_ACK), "SYN-ACK");
	iss = info.seq;
	pcb = TAILQ_FIRST(&tcp_active_pcbs);
	for (i = 0; i <= TCP_SYNMAXRTX; i++) {
		test_conn_send_raw(&c, c.seq, 0, TCP_SYN, c.wnd, NULL, 0);
		while (test_conn_pop_tx(&c, &info))
			synacks += info.flags == (TCP_SYN | TCP_ACK) && info.seq == iss;
	}
	TEST_ASSERT_EQ(synacks, 1, "the SYN|ACK again, once");
	TEST_ASSERT_EQ(pcb->nrtx, 0, "no retry spent");
	tcp_slowtmr();
	TEST_ASSERT(TAILQ_FIRST(&tcp_active_pcbs) == pcb && pcb->state == SYN_RCVD,
		    "still half-open");
	c.seq = 1001;
	c.ack = iss + 1;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT(c.app.pcb == pcb && pcb->state == ESTABLISHED, "accepted");
	test_tcp_remove_all();
}
#define app (c.app)

/* tcp_new() from a callback, out of control blocks, never recycles the
   pcb whose input runs the callback: tcp_input uses it once it returns. */
static struct tcp_pcb *new_in_cb;

static void tcp_new_at_cap(void)
{
	unit_alloc_limit = unit_alloc_outstanding;
	new_in_cb = tcp_new();
	unit_alloc_limit = 0;
}

static err_t recv_tcp_new(void *arg, struct tcp_pcb *pcb, struct rte_mbuf *p, err_t err)
{
	struct test_app *a = arg;

	(void)pcb;
	(void)err;
	if (p != NULL) {
		rte_pktmbuf_free(p);
		return ERR_OK;
	}
	a->closed++;
	tcp_new_at_cap();
	return ERR_OK;
}

static void err_tcp_new(void *arg, err_t err)
{
	struct test_app *a = arg;

	a->last_err = err;
	if (a->err_calls++ == 0)
		tcp_new_at_cap();
}

/* recv(NULL) as FIN-WAIT-2 enters TIME-WAIT, the only TIME-WAIT pcb */
static void test_tcp_new_in_recv_timewait(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *pcb;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	test_netif_drop_tx(&tn);
	pcb = app.pcb;
	tcp_recv(pcb, recv_tcp_new);
	TEST_ASSERT_EQ(tcp_shutdown(pcb, 0, 1), ERR_OK, "shutdown tx");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && (info.flags & TCP_FIN), "FIN sent");
	c.ack = info.seq + 1;
	test_conn_send(&c, TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(pcb->state, FIN_WAIT_2, "FIN_WAIT_2");
	test_conn_send(&c, TCP_FIN | TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(app.closed, 1, "recv(NULL)");
	TEST_ASSERT(new_in_cb == NULL, "nothing to recycle");
	TEST_ASSERT(TAILQ_FIRST(&tcp_tw_pcbs) == pcb, "TIME-WAIT kept");
	test_tcp_remove_all();
}

/* err(ERR_RST) in LAST-ACK, the only LAST-ACK pcb */
static void test_tcp_new_in_err_last_ack(void)
{
	struct tcp_pcb *pcb;

	TEST_ASSERT(test_conn_open_passive(&c) != NULL, "open");
	pcb = app.pcb;
	tcp_err(pcb, err_tcp_new);
	test_conn_send(&c, TCP_FIN | TCP_ACK, NULL, 0);
	TEST_ASSERT_EQ(tcp_close(pcb), ERR_OK, "close");
	TEST_ASSERT_EQ(pcb->state, LAST_ACK, "LAST_ACK");
	test_netif_drop_tx(&tn);
	test_conn_send(&c, TCP_RST, NULL, 0);
	TEST_ASSERT_EQ(app.err_calls, 1, "err once");
	TEST_ASSERT_EQ(app.last_err, ERR_RST, "ERR_RST");
	TEST_ASSERT(new_in_cb == NULL, "nothing to recycle");
	TEST_ASSERT(TAILQ_EMPTY(&tcp_active_pcbs), "pcb freed");
	test_tcp_remove_all();
}

/* err(ERR_RST) in SYN-RECEIVED (simultaneous open), the only half-open pcb */
static void test_tcp_new_in_err_syn_rcvd(void)
{
	struct test_tcp_info info;
	struct tcp_pcb *pcb;

	test_conn_reset(&c);
	pcb = tcp_new_ip_type(IP_GET_TYPE(&c.peer_ip));
	test_app_attach(&app, pcb);
	tcp_err(pcb, err_tcp_new);
	tcp_bind(pcb, IP_ANY_TYPE, LOCAL_PORT);
	TEST_ASSERT_EQ(tcp_connect(pcb, &c.peer_ip, PEER_PORT, app_connected), ERR_OK, "connect");
	TEST_ASSERT(test_conn_pop_tx(&c, &info) && info.flags == TCP_SYN, "our SYN");
	c.seq = 5000;
	test_conn_send(&c, TCP_SYN, NULL, 0);
	TEST_ASSERT_EQ(pcb->state, SYN_RCVD, "SYN-RECEIVED");
	test_netif_drop_tx(&tn);
	test_conn_send(&c, TCP_RST, NULL, 0);
	TEST_ASSERT_EQ(app.err_calls, 1, "err once");
	TEST_ASSERT_EQ(app.last_err, ERR_RST, "ERR_RST");
	TEST_ASSERT(new_in_cb == NULL, "nothing to recycle");
	TEST_ASSERT(TAILQ_EMPTY(&tcp_active_pcbs), "pcb freed");
	TEST_ASSERT(tcp_pcbs_sane(), "lists consistent");
}

static unsigned suite_start;

static void run_suite(const char *peer)
{
	suite_peer = peer;
	test_conn_init(&c, &tn, peer, PEER_PORT, LOCAL_PORT);
	suite_start = harness_mbufs_in_use();

	RUN_TEST(test_tcp_pcb_api);
	RUN_TEST(test_tcp_listener_misuse);
	RUN_TEST(test_tcp_alloc_failure);
	RUN_TEST(test_tcp_addr_change_aborts);
	RUN_TEST(test_tcp_addr_change_skips_others);
	RUN_TEST(test_tcp_passive_open);
	RUN_TEST(test_tcp_syn_to_closed_port_gets_rst);
	RUN_TEST(test_tcp_options_across_segments);
	RUN_TEST(test_tcp_option_kind_at_end);
	RUN_TEST(test_tcp_tiny_mss);
	RUN_TEST(test_tcp_syn_mss_route);
	RUN_TEST(test_tcp_syn_rcvd_keeps_options);
	RUN_TEST(test_tcp_window_scale);
	RUN_TEST(test_tcp_scaled_window_edge);
	RUN_TEST(test_tcp_sack_recovery);
	RUN_TEST(test_tcp_newreno_recovery);
	RUN_TEST(test_tcp_early_retransmit);
	RUN_TEST(test_tcp_tail_loss_probe);
	RUN_TEST(test_tcp_tlp_not_cwnd_limited);
	RUN_TEST(test_tcp_tlp_long_rtt);
	RUN_TEST(test_tcp_tlp_yields_to_rack);
	RUN_TEST(test_timers_no_catch_up);
	RUN_TEST(test_tcp_rack_reorder_window);
	RUN_TEST(test_tcp_sack_blocks_one_ack);
	RUN_TEST(test_tcp_rack_timer_in_recovery);
	RUN_TEST(test_tcp_bbr_rack_timer_in_recovery);
	RUN_TEST(test_tcp_write_after_loss);
	RUN_TEST(test_tcp_rto_keeps_sack);
	RUN_TEST(test_tcp_rto_no_reo_wnd);
	RUN_TEST(test_tcp_rto_reneging);
	RUN_TEST(test_tcp_rto_not_held_by_nagle);
	RUN_TEST(test_tcp_rack_dsack);
	RUN_TEST(test_tcp_undo_spurious);
	RUN_TEST(test_tcp_no_undo_on_loss);
	RUN_TEST(test_tcp_rto_in_recovery);
	RUN_TEST(test_tcp_rto_in_newreno_recovery);
	RUN_TEST(test_tcp_cc_reno_loss);
	RUN_TEST(test_tcp_cc_cubic_loss);
	RUN_TEST(test_tcp_prr);
	RUN_TEST(test_tcp_prr_recover_fs);
	RUN_TEST(test_tcp_prr_recover_fs_timer);
	RUN_TEST(test_tcp_cc_app_limited);
	RUN_TEST(test_tcp_cc_select);
	RUN_TEST(test_tcp_hystart);
	RUN_TEST(test_tcp_rate_sample);
	RUN_TEST(test_tcp_rate_zero_interval);
	RUN_TEST(test_tcp_pacing);
	RUN_TEST(test_tcp_handshake_data_paced);
	RUN_TEST(test_tcp_bbr_handshake_data_paced);
	RUN_TEST(test_tcp_pacing_gap_bounded);
	RUN_TEST(test_tcp_pacing_carries_fraction);
	RUN_TEST(test_tcp_pace_timer_armed_once);
	RUN_TEST(test_tcp_ack_not_paced);
	RUN_TEST(test_tcp_ack_past_nagle);
	RUN_TEST(test_tcp_nagle_full_segment_with_options);
	RUN_TEST(test_tcp_nagle_small_window);
	RUN_TEST(test_tcp_bbr);
	RUN_TEST(test_tcp_bbr_window_back);
	RUN_TEST(test_tcp_bbr_keeps_bw_app_limited);
	RUN_TEST(test_tcp_active_open);
	RUN_TEST(test_tcp_syn_sent_refuses_data);
	RUN_TEST(test_tcp_syn_sent_rst);
	RUN_TEST(test_tcp_syn_sent_bad_acks);
	RUN_TEST(test_tcp_syn_rcvd_bad_ack_gets_rst);
	RUN_TEST(test_tcp_receive_in_order);
	RUN_TEST(test_tcp_receive_out_of_order);
	RUN_TEST(test_tcp_gap_fill_acked_at_once);
	RUN_TEST(test_tcp_in_order_overlaps_queue);
	RUN_TEST(test_tcp_out_of_order_past_window);
	RUN_TEST(test_tcp_covered_fin);
	RUN_TEST(test_tcp_out_of_order_limit);
	RUN_TEST(test_tcp_out_of_order_count);
	RUN_TEST(test_tcp_out_of_order_pool_short);
	RUN_TEST(test_tcp_out_of_order_alloc_failure);
	RUN_TEST(test_tcp_send_and_ack);
	RUN_TEST(test_tcp_write_large);
	RUN_TEST(test_tcp_small_writes_merge);
	RUN_TEST(test_tcp_write_backpressure);
	RUN_TEST(test_tcp_retransmit_on_rto);
	RUN_TEST(test_tcp_rto_backoff_until_sample);
	RUN_TEST(test_tcp_failed_send_not_recorded);
	RUN_TEST(test_tcp_failed_send_no_congestion_response);
	RUN_TEST(test_tcp_retransmit_while_driver_holds);
	RUN_TEST(test_tcp_retransmit_after_driver_moved_data);
	RUN_TEST(test_tcp_max_retransmissions_abort);
	RUN_TEST(test_tcp_zero_window_probe);
	RUN_TEST(test_tcp_persist_ends_when_probe_acked);
	RUN_TEST(test_tcp_persist_large_window);
	RUN_TEST(test_tcp_persist_split_keeps_fin);
	RUN_TEST(test_tcp_closed_persist_reset);
	RUN_TEST(test_tcp_closed_progress_not_reset);
	RUN_TEST(test_tcp_reordered_segment_keeps_window);
	RUN_TEST(test_tcp_unacceptable_segment);
	RUN_TEST(test_tcp_receive_window_closes_and_reopens);
	RUN_TEST(test_tcp_ack_seqno_within_peer_window);
	RUN_TEST(test_tcp_keepalive);
	RUN_TEST(test_tcp_shut_rd_keepalive);
	RUN_TEST(test_tcp_active_close);
	RUN_TEST(test_tcp_simultaneous_close);
	RUN_TEST(test_tcp_timewait_reopen);
	RUN_TEST(test_tcp_tuple_on_other_netif);
	RUN_TEST(test_tcp_passive_close);
	RUN_TEST(test_tcp_rst_from_peer);
	RUN_TEST(test_tcp_close_with_unread_data);
	RUN_TEST(test_tcp_sent_callback_closes);
	RUN_TEST(test_tcp_callback_closes_on_fin_segment);
	RUN_TEST(test_tcp_listener_closed_mid_handshake);
	RUN_TEST(test_tcp_listener_accept_callback);
	RUN_TEST(test_tcp_accept_set_mid_handshake);
	RUN_TEST(test_tcp_close_in_accept_then_fin);
	RUN_TEST(test_tcp_bulk_send);
	RUN_TEST(test_tcp_bulk_receive);
	RUN_TEST(test_tcp_many_connections);
	RUN_TEST(test_tcp_half_open_recycled);
	RUN_TEST(test_tcp_timewait_recycled);
	RUN_TEST(test_tcp_timewait_owner_told);
	RUN_TEST(test_tcp_timewait_err_aborts_next);
	RUN_TEST(test_tcp_listener_closed_under_syn);
	RUN_TEST(test_tcp_syn_rcvd_dup_syns);
	RUN_TEST(test_tcp_new_in_recv_timewait);
	RUN_TEST(test_tcp_new_in_err_last_ack);
	RUN_TEST(test_tcp_new_in_err_syn_rcvd);
	RUN_TEST(test_tcp_connect_rules);
	RUN_TEST(test_tcp_reuseaddr_connect);
	RUN_TEST(test_tcp_ephemeral_ports);
	RUN_TEST(test_tcp_half_open_limit);
	RUN_TEST(test_tcp_connect_retries_three_minutes);
	RUN_TEST(test_tcp_handshake_rto_keeps_slow_start);
	RUN_TEST(test_tcp_handshake_rtt_sample);
	RUN_TEST(test_tcp_simultaneous_open);
	RUN_TEST(test_tcp_simultaneous_open_window);
	RUN_TEST(test_tcp_throughput);

	test_conn_reset(&c);
	tests_run++;
	if (!tcp_pcbs_sane()) {
		fprintf(stderr, "FAIL: tcp pcb lists are not sane\n");
		tests_failed++;
	}
	if (harness_mbufs_in_use() != suite_start) {
		fprintf(stderr, "FAIL: tcp suite (%s) leaked %u mbufs\n", peer,
			harness_mbufs_in_use() - suite_start);
		tests_failed++;
	}
}

void test_tcp(void)
{
	test_netif_add(&tn, "192.168.3.1", "255.255.255.0");
	test_netif_add_ip6(&tn, "fc00:3::1");
	tn.capture = 1;

	printf("  -- over IPv4\n");
	run_suite("192.168.3.2");
	printf("  -- over IPv6\n");
	run_suite("fc00:3::2");

	test_netif_remove(&tn);
}
