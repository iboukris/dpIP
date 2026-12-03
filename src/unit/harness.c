/* SPDX-License-Identifier: BSD-3-Clause */
#include "harness.h"
#include "test.h"

#include "dpip/ip4.h"

#include <arpa/inet.h>
#include <rte_arp.h>

const struct rte_ether_addr test_peer_mac = { .addr_bytes = { 2, 2, 2, 2, 2, 2 } };

struct rte_mempool *unit_pktmbuf_pool;
__thread size_t unit_alloc_limit;
__thread size_t unit_alloc_outstanding;

static void *harness_alloc(void *ctx, memp_t type, size_t size)
{
	(void)ctx;
	(void)type;
	if (unit_alloc_limit && unit_alloc_outstanding >= unit_alloc_limit)
		return NULL;
	unit_alloc_outstanding++;
	return malloc(size);
}

static void harness_free(void *ctx, memp_t type, void *ptr)
{
	(void)ctx;
	(void)type;
	unit_alloc_outstanding--;
	free(ptr);
}

int harness_stack_init(void)
{
	static const struct dpip_allocator allocator = {
		.alloc = harness_alloc,
		.free = harness_free,
	};
	struct dpip_config config = {
		.pktmbuf_pool = unit_pktmbuf_pool,	/* mempools are MT-safe */
		.allocator = &allocator,
	};

	return dpip_init(&config);
}

int harness_init(int argc, char **argv)
{
	if (rte_eal_init(argc, argv) < 0) {
		fprintf(stderr, "rte_eal_init failed\n");
		return -1;
	}
	unit_pktmbuf_pool = rte_pktmbuf_pool_create("unit_mbuf_pool", 8192, 0, 0,
						    RTE_MBUF_DEFAULT_BUF_SIZE,
						    rte_socket_id());
	if (unit_pktmbuf_pool == NULL) {
		fprintf(stderr, "rte_pktmbuf_pool_create failed\n");
		return -1;
	}
	if (harness_stack_init() != 0) {
		fprintf(stderr, "dpip_init failed\n");
		return -1;
	}
	return 0;
}

unsigned harness_mbufs_in_use(void)
{
	/* no per-lcore cache (created with cache_size 0), so this is exact */
	return rte_mempool_in_use_count(unit_pktmbuf_pool);
}

/* ---- capturing netif ------------------------------------------------- */

static err_t test_netif_linkoutput(struct netif *netif, struct rte_mbuf *p)
{
	struct test_netif *tn = netif->state;

	if (tn->fail)
		return ERR_IF;
	tn->tx_calls++;
	tn->tx_bytes += rte_pktmbuf_pkt_len(p);
	tn->last_ol_flags = p->ol_flags;
	tn->last_l3_len = p->l3_len;
	tn->last_l4_len = p->l4_len;
	if (tn->capture) {
		unsigned next = (tn->tx_tail + 1) % TEST_NETIF_TX_RING;
		if (next != tn->tx_head) {
			tn->tx[tn->tx_tail] = rte_pktmbuf_copy(p, unit_pktmbuf_pool,
							       0, rte_pktmbuf_pkt_len(p));
			if (tn->tx[tn->tx_tail] == NULL) {
				fprintf(stderr, "test netif: mbuf pool exhausted (%u in use)\n",
					harness_mbufs_in_use());
				abort();
			}
			tn->tx_tail = next;
		}
	}
	if (tn->mangle) {
		rte_pktmbuf_adj(p, RTE_MIN(rte_pktmbuf_data_len(p), 40));
		p->pkt_len = p->data_len;
	}
	/* like a PMD: hold a reference across "transmit", then drop it (or
	   keep it until test_netif_release, like a NIC until TX completion) */
	rte_pktmbuf_refcnt_update(p, 1);
	if (tn->hold && tn->nheld < TEST_NETIF_TX_RING)
		tn->held[tn->nheld++] = p;
	else
		rte_pktmbuf_free(p);
	return ERR_OK;
}

void test_netif_release(struct test_netif *tn)
{
	while (tn->nheld)
		rte_pktmbuf_free(tn->held[--tn->nheld]);
}

static err_t test_netif_output(struct netif *netif, struct rte_mbuf *p,
			       const ip4_addr_t *ipaddr)
{
	(void)ipaddr;
	return test_netif_linkoutput(netif, p);
}

static err_t test_netif_output_ip6(struct netif *netif, struct rte_mbuf *p,
				   const ip6_addr_t *ipaddr)
{
	(void)ipaddr;
	return test_netif_linkoutput(netif, p);
}

static err_t test_netif_init(struct netif *netif)
{
	netif->mtu = 1500;
	netif->flags = NETIF_FLAG_BROADCAST | NETIF_FLAG_ETHARP;
	netif->hwaddr_len = 6;
	memset(netif->hwaddr, 0x02, 6);
	netif->name[0] = 'u';
	netif->name[1] = 't';
	netif->output = test_netif_output;
	netif->output_ip6 = test_netif_output_ip6;
	netif->linkoutput = test_netif_linkoutput;
	return ERR_OK;
}

void test_netif_add(struct test_netif *tn, const char *ip, const char *mask)
{
	ip4_addr_t a, m;

	memset(tn, 0, sizeof(*tn));
	inet_pton(AF_INET, ip, &a);
	inet_pton(AF_INET, mask, &m);
	ip_addr_set_ip4_u32(&tn->ip, a.addr);
	netif_add(&tn->netif, &a, &m, &a, tn, test_netif_init);
	netif_set_default(&tn->netif);
	netif_set_link_up(&tn->netif);
	netif_set_up(&tn->netif);
}

void test_netif_add_ip6(struct test_netif *tn, const char *ip6)
{
	test_ipaddr(&tn->ip6, ip6);
	netif_add_ip6_address(&tn->netif, ip_2_ip6(&tn->ip6), NULL);
}

void test_netif_remove(struct test_netif *tn)
{
	test_netif_drop_tx(tn);
	test_netif_release(tn);
	netif_remove(&tn->netif);
}

struct rte_mbuf *test_netif_pop_tx(struct test_netif *tn)
{
	struct rte_mbuf *m;

	if (tn->tx_head == tn->tx_tail)
		return NULL;
	m = tn->tx[tn->tx_head];
	if (m->buf_addr == NULL || m->refcnt == 0) {
		/* the stack wrote over or freed an mbuf it does not own */
		fprintf(stderr, "test netif: captured mbuf %p clobbered\n", (void *)m);
		abort();
	}
	tn->tx_head = (tn->tx_head + 1) % TEST_NETIF_TX_RING;
	return m;
}

void test_netif_drop_tx(struct test_netif *tn)
{
	struct rte_mbuf *m;

	while ((m = test_netif_pop_tx(tn)) != NULL)
		rte_pktmbuf_free(m);
}

/* ---- packet builders ------------------------------------------------- */

void test_ipaddr(ip_addr_t *a, const char *s)
{
	if (!ipaddr_aton(s, a)) {
		fprintf(stderr, "bad address %s\n", s);
		abort();
	}
}

static u16_t ip_hlen(const struct rte_mbuf *p)
{
	return (rte_pktmbuf_mtod(p, const u8_t *)[0] >> 4) == 6 ? IP6_HLEN : IP_HLEN;
}

struct rte_mbuf *test_ip_packet(const ip_addr_t *src, const ip_addr_t *dst,
				u8_t proto, u16_t payload_len, void **payload)
{
	struct rte_mbuf *p = rte_pktmbuf_alloc(unit_pktmbuf_pool);
	u16_t hlen = IP_IS_V6(src) ? IP6_HLEN : IP_HLEN;

	if (p == NULL)
		return NULL;
	if (rte_pktmbuf_append(p, hlen + payload_len) == NULL) {
		rte_pktmbuf_free(p);
		return NULL;
	}
	if (IP_IS_V6(src)) {
		struct rte_ipv6_hdr *iph = rte_pktmbuf_mtod(p, struct rte_ipv6_hdr *);

		memset(iph, 0, hlen);
		iph->vtc_flow = rte_cpu_to_be_32(0x60000000);
		iph->payload_len = rte_cpu_to_be_16(payload_len);
		iph->proto = proto;
		iph->hop_limits = 64;
		memcpy(&iph->src_addr, ip_2_ip6(src)->addr, 16);
		memcpy(&iph->dst_addr, ip_2_ip6(dst)->addr, 16);
	} else {
		struct rte_ipv4_hdr *iph = rte_pktmbuf_mtod(p, struct rte_ipv4_hdr *);

		memset(iph, 0, hlen);
		iph->version_ihl = 0x45;
		iph->total_length = rte_cpu_to_be_16(hlen + payload_len);
		iph->packet_id = rte_cpu_to_be_16(1);
		iph->time_to_live = 64;
		iph->next_proto_id = proto;
		iph->src_addr = ip4_addr_get_u32(ip_2_ip4(src));
		iph->dst_addr = ip4_addr_get_u32(ip_2_ip4(dst));
		iph->hdr_checksum = rte_ipv4_cksum(iph);
	}
	if (payload)
		*payload = rte_pktmbuf_mtod_offset(p, void *, hlen);
	return p;
}

void test_ip_set_ttl(struct rte_mbuf *p, u8_t ttl)
{
	if (ip_hlen(p) == IP6_HLEN) {
		rte_pktmbuf_mtod(p, struct rte_ipv6_hdr *)->hop_limits = ttl;
	} else {
		struct rte_ipv4_hdr *iph = rte_pktmbuf_mtod(p, struct rte_ipv4_hdr *);

		iph->time_to_live = ttl;
		iph->hdr_checksum = 0;
		iph->hdr_checksum = rte_ipv4_cksum(iph);
	}
}

void test_ip4_set_frag(struct rte_mbuf *p, u16_t id, u16_t offset, int more, int df)
{
	struct rte_ipv4_hdr *iph = rte_pktmbuf_mtod(p, struct rte_ipv4_hdr *);

	iph->packet_id = rte_cpu_to_be_16(id);
	iph->fragment_offset = rte_cpu_to_be_16((offset / 8) |
						(more ? RTE_IPV4_HDR_MF_FLAG : 0) |
						(df ? RTE_IPV4_HDR_DF_FLAG : 0));
	iph->hdr_checksum = 0;
	iph->hdr_checksum = rte_ipv4_cksum(iph);
}

/* One's complement sum of 16-bit big-endian words, folded.  The suites
   check the stack's inet_chksum against this, so it shares nothing with it. */
static u16_t ones_sum(const u8_t *d, u32_t len, u32_t sum)
{
	u32_t i;

	for (i = 0; i + 1 < len; i += 2)
		sum += (u32_t)d[i] << 8 | d[i + 1];
	if (len & 1)
		sum += (u32_t)d[len - 1] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (u16_t)sum;
}

/* Checksum, as it goes into the header, of what follows p's first off
   bytes, over the pseudo header (src and dst: 4 or 16 bytes). */
static u16_t pseudo_cksum(const struct rte_mbuf *p, u16_t off, u8_t proto, u16_t len,
			  const void *src, const void *dst, int v6)
{
	static __thread u8_t buf[65536];
	u8_t ph[40];
	u32_t n = rte_pktmbuf_pkt_len(p) - off, alen = v6 ? 16 : 4, sum;
	const u8_t *d = rte_pktmbuf_read(p, off, n, buf);

	memset(ph, 0, sizeof(ph));
	memcpy(ph, src, alen);
	memcpy(ph + alen, dst, alen);
	if (v6) {
		ph[34] = len >> 8;
		ph[35] = len & 0xff;
		ph[39] = proto;
	} else {
		ph[9] = proto;
		ph[10] = len >> 8;
		ph[11] = len & 0xff;
	}
	sum = ones_sum(ph, v6 ? 40 : 12, 0);
	return rte_cpu_to_be_16((u16_t)~ones_sum(d, n, sum));
}

u16_t test_transport_cksum(struct rte_mbuf *p, u8_t proto, u16_t len,
			   const ip_addr_t *src, const ip_addr_t *dst)
{
	if (IP_IS_V6(src))
		return pseudo_cksum(p, ip_hlen(p), proto, len, ip_2_ip6(src)->addr,
				    ip_2_ip6(dst)->addr, 1);
	return pseudo_cksum(p, ip_hlen(p), proto, len, &ip_2_ip4(src)->addr,
			    &ip_2_ip4(dst)->addr, 0);
}

struct rte_mbuf *test_mbuf_chain(const void *data, u32_t len)
{
	struct rte_mbuf *head = NULL, *m;
	const u8_t *d = data;

	do {
		u16_t n = (u16_t)RTE_MIN(len, 1500U);

		m = pbuf_alloc(n);
		if (m == NULL) {
			rte_pktmbuf_free(head);
			return NULL;
		}
		memcpy(rte_pktmbuf_mtod(m, void *), d, n);
		if (head == NULL)
			head = m;
		else
			rte_pktmbuf_chain(head, m);
		d += n;
		len -= n;
	} while (len);
	return head;
}

struct rte_mbuf *test_udp_packet(const ip_addr_t *src, u16_t sport,
				 const ip_addr_t *dst, u16_t dport,
				 const void *data, u16_t len)
{
	struct udp_hdr *uh;
	struct rte_mbuf *p = test_ip_packet(src, dst, IP_PROTO_UDP, UDP_HLEN + len,
					    (void **)&uh);

	if (p == NULL)
		return NULL;
	uh->src = rte_cpu_to_be_16(sport);
	uh->dest = rte_cpu_to_be_16(dport);
	uh->len = rte_cpu_to_be_16(UDP_HLEN + len);
	uh->chksum = 0;
	if (len)
		memcpy(uh + 1, data, len);
	uh->chksum = test_transport_cksum(p, IP_PROTO_UDP, UDP_HLEN + len, src, dst);
	return p;
}

struct rte_mbuf *test_tcp_segment(const ip_addr_t *src, u16_t src_port,
				  const ip_addr_t *dst, u16_t dst_port,
				  u32_t seq, u32_t ack, u8_t flags, u16_t wnd,
				  const void *data, u16_t len)
{
	struct tcp_hdr *tcph;
	struct rte_mbuf *p = test_ip_packet(src, dst, IP_PROTO_TCP, TCP_HLEN + len,
					    (void **)&tcph);

	if (p == NULL)
		return NULL;
	memset(tcph, 0, TCP_HLEN);
	tcph->src_port = rte_cpu_to_be_16(src_port);
	tcph->dst_port = rte_cpu_to_be_16(dst_port);
	tcph->sent_seq = rte_cpu_to_be_32(seq);
	tcph->recv_ack = rte_cpu_to_be_32(ack);
	TCPH_HDRLEN_FLAGS_SET(tcph, TCP_HLEN / 4, flags);
	tcph->rx_win = rte_cpu_to_be_16(wnd);
	if (len)
		memcpy(tcph + 1, data, len);
	tcph->cksum = test_transport_cksum(p, IP_PROTO_TCP, TCP_HLEN + len, src, dst);
	return p;
}

struct rte_mbuf *test_eth_frame(struct rte_mbuf *p, const struct netif *netif,
				u16_t ethertype, u16_t vlan)
{
	struct rte_ether_hdr *eth;
	u16_t *tag;

	if (vlan) {
		rte_pktmbuf_prepend(p, 4);
		tag = rte_pktmbuf_mtod(p, u16_t *);
		tag[0] = rte_cpu_to_be_16(vlan);
		tag[1] = rte_cpu_to_be_16(ethertype);
		ethertype = RTE_ETHER_TYPE_VLAN;
	}
	rte_pktmbuf_prepend(p, sizeof(*eth));
	eth = rte_pktmbuf_mtod(p, struct rte_ether_hdr *);
	memcpy(&eth->dst_addr, netif->hwaddr, 6);
	eth->src_addr = test_peer_mac;
	eth->ether_type = rte_cpu_to_be_16(ethertype);
	return p;
}

struct rte_mbuf *test_arp_reply(const struct netif *netif, const char *ip)
{
	struct rte_mbuf *p = pbuf_alloc(sizeof(struct rte_arp_hdr));
	struct rte_arp_hdr *arp = rte_pktmbuf_mtod(p, struct rte_arp_hdr *);
	ip4_addr_t a;

	ip4addr_aton(ip, &a);
	arp->arp_hardware = rte_cpu_to_be_16(RTE_ARP_HRD_ETHER);
	arp->arp_protocol = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);
	arp->arp_hlen = 6;
	arp->arp_plen = 4;
	arp->arp_opcode = rte_cpu_to_be_16(RTE_ARP_OP_REPLY);
	arp->arp_data.arp_sha = test_peer_mac;
	arp->arp_data.arp_sip = a.addr;
	memcpy(&arp->arp_data.arp_tha, netif->hwaddr, 6);
	arp->arp_data.arp_tip = ip4_addr_get_u32(netif_ip4_addr(netif));
	return p;
}

struct rte_mbuf *test_nd_packet(const ip_addr_t *src, const ip_addr_t *dst,
				const void *msg, u16_t len)
{
	u8_t *h;
	struct rte_mbuf *p = test_ip_packet(src, dst, IP6_NEXTH_ICMP6, len, (void **)&h);

	test_ip_set_ttl(p, 255);
	memcpy(h, msg, len);
	h[2] = h[3] = 0;
	*(u16_t *)(h + 2) = test_transport_cksum(p, IP6_NEXTH_ICMP6, len, src, dst);
	return p;
}

void test_ip_input(struct test_netif *tn, struct rte_mbuf *p)
{
	if ((rte_pktmbuf_mtod(p, u8_t *)[0] >> 4) == 6)
		ip6_input(p, &tn->netif);
	else
		ip4_input(p, &tn->netif);
}

int test_tcp_decode(const struct rte_mbuf *m, struct test_tcp_info *info)
{
	const struct tcp_hdr *tcph;
	u16_t iplen, ihl, thl, sum, ipsum = 0;

	if (ip_hlen(m) == IP6_HLEN) {
		const struct rte_ipv6_hdr *iph = rte_pktmbuf_mtod(m, const struct rte_ipv6_hdr *);

		if (rte_pktmbuf_data_len(m) < IP6_HLEN + TCP_HLEN || iph->proto != IP_PROTO_TCP)
			return -1;
		ihl = IP6_HLEN;
		iplen = IP6_HLEN + rte_be_to_cpu_16(iph->payload_len);
		sum = pseudo_cksum(m, ihl, IP_PROTO_TCP, iplen - ihl, &iph->src_addr,
				   &iph->dst_addr, 1);
	} else {
		const struct rte_ipv4_hdr *iph = rte_pktmbuf_mtod(m, const struct rte_ipv4_hdr *);

		if (rte_pktmbuf_data_len(m) < IP_HLEN + TCP_HLEN || iph->next_proto_id != IP_PROTO_TCP)
			return -1;
		ihl = (iph->version_ihl & 0x0f) * 4;
		iplen = rte_be_to_cpu_16(iph->total_length);
		sum = pseudo_cksum(m, ihl, IP_PROTO_TCP, iplen - ihl, &iph->src_addr,
				   &iph->dst_addr, 0);
		if (!(m->ol_flags & RTE_MBUF_F_TX_IP_CKSUM))
			ipsum = (u16_t)~ones_sum((const u8_t *)iph, ihl, 0);
	}
	/* every segment a test looks at was summed right, unless that was
	   left to the device */
	if (ipsum != 0 || (sum != 0 && !(m->ol_flags & RTE_MBUF_F_TX_L4_MASK))) {
		fprintf(stderr, "FAIL: TCP segment with a bad %s checksum\n",
			ipsum != 0 ? "IP header" : "TCP");
		tests_failed++;
	}
	tcph = rte_pktmbuf_mtod_offset(m, const struct tcp_hdr *, ihl);
	thl = TCPH_HDRLEN_BYTES(tcph);
	info->seq = rte_be_to_cpu_32(tcph->sent_seq);
	info->ack = rte_be_to_cpu_32(tcph->recv_ack);
	info->flags = TCPH_FLAGS(tcph);
	info->wnd = rte_be_to_cpu_16(tcph->rx_win);
	info->src_port = rte_be_to_cpu_16(tcph->src_port);
	info->dst_port = rte_be_to_cpu_16(tcph->dst_port);
	info->len = iplen - ihl - thl;
	return 0;
}

void test_tcp_remove_all(void)
{
	struct tcp_pcb *pcb;

	while ((pcb = TAILQ_FIRST(&tcp_active_pcbs)) != NULL)
		tcp_abort(pcb);
	while ((pcb = TAILQ_FIRST(&tcp_listen_pcbs)) != NULL)
		tcp_close(pcb);
	while ((pcb = TAILQ_FIRST(&tcp_tw_pcbs)) != NULL)
		tcp_abort(pcb);
}

/* ---- simulated TCP peer ---------------------------------------------- */

static void app_err(void *arg, err_t err)
{
	struct test_app *app = arg;

	app->err_calls++;
	app->last_err = err;
	app->pcb = NULL;
}

static err_t app_recv(void *arg, struct tcp_pcb *pcb, struct rte_mbuf *p, err_t err)
{
	struct test_app *app = arg;

	(void)err;
	if (p == NULL) {
		app->closed++;
		return ERR_OK;
	}
	if (app->recv_bytes + rte_pktmbuf_pkt_len(p) <= sizeof(app->recv_buf))
		pbuf_copy_partial(p, app->recv_buf + app->recv_bytes,
				  rte_pktmbuf_pkt_len(p), 0);
	app->recv_bytes += rte_pktmbuf_pkt_len(p);
	if (app->hold)
		app->held += rte_pktmbuf_pkt_len(p);
	else
		tcp_recved(pcb, rte_pktmbuf_pkt_len(p));
	rte_pktmbuf_free(p);
	return ERR_OK;
}

static err_t app_sent(void *arg, struct tcp_pcb *pcb, u32_t len)
{
	struct test_app *app = arg;

	(void)pcb;
	app->sent_calls++;
	app->sent_bytes += len;
	return ERR_OK;
}

void test_app_attach(struct test_app *app, struct tcp_pcb *pcb)
{
	app->pcb = pcb;
	tcp_arg(pcb, app);
	tcp_recv(pcb, app_recv);
	tcp_sent(pcb, app_sent);
	tcp_err(pcb, app_err);
}

static err_t app_accept(void *arg, struct tcp_pcb *newpcb, err_t err)
{
	struct test_app *app = arg;

	if (err != ERR_OK)
		return err;
	app->accepted++;
	test_app_attach(app, newpcb);
	return ERR_OK;
}

void test_conn_init(struct test_conn *c, struct test_netif *tn,
		    const char *peer_ip, u16_t peer_port, u16_t local_port)
{
	memset(c, 0, sizeof(*c));
	c->tn = tn;
	test_ipaddr(&c->peer_ip, peer_ip);
	c->local_ip = IP_IS_V6(&c->peer_ip) ? &tn->ip6 : &tn->ip;
	c->peer_port = peer_port;
	c->local_port = local_port;
	c->wnd = 65535;
}

void test_conn_reset(struct test_conn *c)
{
	test_tcp_remove_all();
	test_netif_drop_tx(c->tn);
	memset(&c->app, 0, sizeof(c->app));
	c->wnd = 65535;
}

void test_conn_send_raw(struct test_conn *c, u32_t seq, u32_t ack, u8_t flags,
			u16_t wnd, const void *data, u16_t len)
{
	test_ip_input(c->tn, test_tcp_segment(&c->peer_ip, c->peer_port, c->local_ip,
					      c->local_port, seq, ack, flags, wnd,
					      data, len));
}

void test_conn_send(struct test_conn *c, u8_t flags, const void *data, u16_t len)
{
	test_conn_send_raw(c, c->seq, c->ack, flags, c->wnd, data, len);
	c->seq += len + ((flags & (TCP_SYN | TCP_FIN)) ? 1 : 0);
}

int test_conn_pop_tx(struct test_conn *c, struct test_tcp_info *info)
{
	struct rte_mbuf *m = test_netif_pop_tx(c->tn);
	int ok;

	if (m == NULL)
		return 0;
	ok = test_tcp_decode(m, info) == 0;
	rte_pktmbuf_free(m);
	return ok;
}

int test_conn_drain_tx(struct test_conn *c, u32_t *bytes)
{
	struct test_tcp_info info;
	int n = 0;

	while (test_conn_pop_tx(c, &info)) {
		u32_t end = info.seq + info.len +
			    ((info.flags & (TCP_SYN | TCP_FIN)) ? 1 : 0);

		if (TCP_SEQ_GT(end, c->ack))
			c->ack = end;
		if (info.len) {
			n++;
			if (bytes)
				*bytes += info.len;
		}
	}
	return n;
}

err_t test_app_accept(void *arg, struct tcp_pcb *newpcb, err_t err)
{
	return app_accept(arg, newpcb, err);
}

int test_conn_accept(struct test_conn *c, struct tcp_pcb *lpcb)
{
	struct test_tcp_info info;

	tcp_arg(lpcb, &c->app);	/* the accept callback attaches this app */
	tcp_accept(lpcb, app_accept);
	c->seq = 1000;
	c->ack = 0;
	test_conn_send(c, TCP_SYN, NULL, 0);
	if (!test_conn_pop_tx(c, &info) || info.flags != (TCP_SYN | TCP_ACK))
		return 0;
	c->ack = info.seq + 1;
	test_conn_send(c, TCP_ACK, NULL, 0);
	return c->app.pcb != NULL && c->app.pcb->state == ESTABLISHED;
}

struct tcp_pcb *test_conn_open_passive(struct test_conn *c)
{
	struct tcp_pcb *lpcb;

	test_conn_reset(c);
	lpcb = tcp_new();
	if (lpcb == NULL)
		return NULL;
	tcp_bind(lpcb, IP_ANY_TYPE, c->local_port);
	tcp_listen(lpcb);
	return test_conn_accept(c, lpcb) ? lpcb : NULL;
}
