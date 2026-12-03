/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2022 Kenichi Yasukata
 * Copyright (c) 2025 Isaac Boukris
 * Copyright (c) 2025 Hagit Levit
 */

/*
 * A minimal HTTP/1.1 server for one body of CONTENT_LEN 'A's: GET with an
 * optional "Range: bytes=" (one range) gets 206, or 416 when unsatisfiable,
 * otherwise 200 with the whole body; the connection is kept alive unless
 * the path is /close or the client has half-closed.  Requests are served
 * in order as they complete, however the segments split them.  Anything
 * that is not a GET closes the connection.  GET /tcpinfo answers with the
 * connection's own tcp_get_info(), a "name value" per line.
 */

#include "example.h"

#include <ctype.h>
#include <strings.h>

#define HTTP_REQ_MAX 2048	/* a header block longer than this is refused */

static char *httpbuf;		/* the body */
static size_t httpdatalen;

struct http_conn {
	char req[HTTP_REQ_MAX];	/* received, not yet answered */
	size_t req_len;
	char hdr[1024];		/* response header (and a /tcpinfo body) */
	size_t hdrlen;
	size_t start;		/* body slice served */
	size_t total;		/* header + slice */
	size_t offset;		/* bytes of the response queued so far */
	bool busy;		/* a response is being queued */
	bool close_after;	/* close once the responses are queued */
	bool eof;		/* the client half-closed */
};

static void http_close(struct tcp_pcb *pcb, struct http_conn *st)
{
	tcp_arg(pcb, NULL);
	tcp_recv(pcb, NULL);
	tcp_sent(pcb, NULL);
	tcp_err(pcb, NULL);
	free(st);
	tcp_close(pcb);	/* the FIN follows what is queued */
}

/* Digits at *s into *v; false on none or on overflow. */
static bool parse_size(const char **s, const char *end, size_t *v)
{
	const char *p = *s;

	*v = 0;
	while (p < end && isdigit((unsigned char)*p)) {
		size_t d = (size_t)(*p - '0');

		if (*v > (SIZE_MAX - d) / 10)
			return false;
		*v = *v * 10 + d;
		p++;
	}
	if (p == *s)
		return false;
	*s = p;
	return true;
}

/* The Range header of the request in [req, end): 1 with the slice in
   [*first, *last], 0 for none or one we ignore (malformed, several ranges:
   RFC 9110 14.2 lets us), -1 when unsatisfiable. */
static int parse_range(const char *req, const char *end, size_t total,
		       size_t *first, size_t *last)
{
	const char *line, *p = NULL;

	for (line = req; line < end; line = p + 1) {
		p = memchr(line, '\n', (size_t)(end - line));
		if (p == NULL)
			return 0;
		if ((size_t)(p - line) > 6 && strncasecmp(line, "Range:", 6) == 0)
			break;
	}
	if (line >= end)
		return 0;
	for (p = line + 6; p < end && *p == ' '; p++)
		;
	if (end - p < 6 || strncmp(p, "bytes=", 6) != 0)
		return 0;
	p += 6;
	if (p < end && *p == '-') {		/* the last n bytes */
		size_t n;

		p++;
		if (!parse_size(&p, end, &n))
			return 0;
		if (n == 0 || total == 0)
			return -1;
		*first = n >= total ? 0 : total - n;
		*last = total - 1;
	} else {
		if (!parse_size(&p, end, first) || p >= end || *p++ != '-')
			return 0;
		if (p < end && isdigit((unsigned char)*p)) {
			if (!parse_size(&p, end, last) || *last < *first)
				return 0;
		} else {
			*last = SIZE_MAX;
		}
		if (*first >= total)
			return -1;
		if (*last >= total)
			*last = total - 1;
	}
	if (p < end && *p != '\r' && *p != '\n')
		return 0;	/* a list of ranges, or trailing junk */
	return 1;
}

/* tcp_get_info() as text */
static int http_tcpinfo(const struct tcp_pcb *pcb, char *buf, size_t size)
{
	struct tcp_conn_info i;

	tcp_get_info(pcb, &i);
	return snprintf(buf, size,
		"state %d\nmss %u\ncc %s\nsack %u\ntimestamps %u\n"
		"srtt_us %u\nrttvar_us %u\nmin_rtt_us %u\nrto_ms %u\n"
		"cwnd %u\nssthresh %u\nsnd_wnd %u\nrcv_wnd %u\nin_flight %u\n"
		"pacing_rate %" PRIu64 "\ndelivery_rate %" PRIu64 "\n"
		"bytes_sent %" PRIu64 "\nbytes_retrans %" PRIu64 "\n"
		"bytes_acked %" PRIu64 "\nbytes_received %" PRIu64 "\n"
		"segs_retrans %u\nrecoveries %u\ntimeouts %u\ntlps %u\nundos %u\n"
		"reordering %u\n",
		(int)i.state, i.mss, i.cc, i.sack, i.timestamps,
		i.srtt_us, i.rttvar_us, i.min_rtt_us, i.rto_ms,
		i.cwnd, i.ssthresh, i.snd_wnd, i.rcv_wnd, i.in_flight,
		i.pacing_rate, i.delivery_rate,
		i.bytes_sent, i.bytes_retrans, i.bytes_acked, i.bytes_received,
		i.segs_retrans, i.recoveries, i.timeouts, i.tlps, i.undos,
		i.reordering);
}

/* Queue as much of the response as fits; the sent callback resumes. */
static void http_write_more(struct tcp_pcb *pcb, struct http_conn *st)
{
	while (st->offset < st->total) {
		size_t rem;
		const char *src;
		u32_t len;

		if (st->offset < st->hdrlen) {
			src = st->hdr + st->offset;
			rem = st->hdrlen - st->offset;
		} else {
			src = httpbuf + st->start + (st->offset - st->hdrlen);
			rem = st->total - st->offset;
		}
		len = (u32_t)RTE_MIN(rem, (size_t)tcp_sndbuf(pcb));
		if (len == 0 || tcp_write(pcb, src, len, TCP_WRITE_FLAG_COPY) != ERR_OK)
			break;
		st->offset += len;
	}
	tcp_output(pcb);
	if (st->offset == st->total)
		st->busy = false;
}

/* Answer the requests buffered in st->req, one at a time as the previous
   response is queued; close when not a GET, cut short, or done. */
static void http_serve(struct tcp_pcb *pcb, struct http_conn *st)
{
	while (!st->busy) {
		char *end = NULL;
		size_t i, first = 0, last = 0, hl;
		int r;

		for (i = 3; i < st->req_len; i++) {
			if (memcmp(st->req + i - 3, "\r\n\r\n", 4) == 0) {
				end = st->req + i + 1;
				break;
			}
		}
		if ((st->req_len >= 4 && strncmp(st->req, "GET ", 4) != 0) ||
		    (end == NULL && (st->eof || st->close_after ||
				     st->req_len == sizeof(st->req)))) {
			http_close(pcb, st);
			return;
		}
		if (end == NULL)
			return;		/* wait for the rest */

		hl = (size_t)(end - st->req);
		if (hl >= 10 && strncmp(st->req, "GET /close", 10) == 0)
			st->close_after = true;
		r = parse_range(st->req, end, httpdatalen, &first, &last);
		if (hl >= 13 && strncmp(st->req, "GET /tcpinfo ", 13) == 0) {
			char body[640];
			int n = http_tcpinfo(pcb, body, sizeof(body));

			if (n < 0 || n >= (int)sizeof(body)) {
				http_close(pcb, st);	/* cut: not served */
				return;
			}
			st->hdrlen = (size_t)snprintf(st->hdr, sizeof(st->hdr),
				"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
				"Content-Length: %d\r\n\r\n%s", n, body);
			st->start = 0;
			st->total = st->hdrlen;
		} else if (r > 0) {
			st->hdrlen = (size_t)snprintf(st->hdr, sizeof(st->hdr),
				"HTTP/1.1 206 Partial Content\r\n"
				"Content-Range: bytes %zu-%zu/%zu\r\n"
				"Content-Length: %zu\r\n%s\r\n",
				first, last, httpdatalen, last - first + 1,
				st->close_after ? "Connection: close\r\n" : "");
			st->start = first;
			st->total = st->hdrlen + (last - first + 1);
		} else if (r < 0) {
			st->hdrlen = (size_t)snprintf(st->hdr, sizeof(st->hdr),
				"HTTP/1.1 416 Range Not Satisfiable\r\n"
				"Content-Range: bytes */%zu\r\n"
				"Content-Length: 0\r\n%s\r\n", httpdatalen,
				st->close_after ? "Connection: close\r\n" : "");
			st->start = 0;
			st->total = st->hdrlen;
		} else {
			st->hdrlen = (size_t)snprintf(st->hdr, sizeof(st->hdr),
				"HTTP/1.1 200 OK\r\n"
				"Content-Length: %zu\r\n"
				"Connection: %s\r\n\r\n", httpdatalen,
				st->close_after ? "close" : "keep-alive");
			st->start = 0;
			st->total = st->hdrlen + httpdatalen;
		}
		if (st->hdrlen >= sizeof(st->hdr)) {
			http_close(pcb, st);	/* cut: not served */
			return;
		}
		st->offset = 0;
		st->busy = true;
		/* the request is answered: the next one moves up */
		st->req_len -= hl;
		memmove(st->req, end, st->req_len);
		http_write_more(pcb, st);
	}
}

static err_t http_sent(void *arg, struct tcp_pcb *pcb, u32_t len)
{
	struct http_conn *st = arg;

	(void)len;
	if (st == NULL)
		return ERR_OK;
	http_write_more(pcb, st);
	http_serve(pcb, st);
	return ERR_OK;
}

/* A response whose first tcp_write() failed (no mbufs or control blocks)
   has nothing in flight, so no sent callback comes: the poll timer retries.
   Only the write: the sent callbacks for it serve the next request, and
   nothing may close the pcb from here (the timer uses it afterwards). */
static err_t http_poll(void *arg, struct tcp_pcb *pcb)
{
	struct http_conn *st = arg;

	if (st != NULL && st->busy)
		http_write_more(pcb, st);
	return ERR_OK;
}

static err_t http_recv(void *arg, struct tcp_pcb *pcb, struct rte_mbuf *p, err_t err)
{
	struct http_conn *st = arg;
	u32_t len;

	(void)err;
	if (p == NULL) {
		/* half-closed: what was asked for is still answered */
		st->eof = true;
		http_serve(pcb, st);
		return ERR_OK;
	}
	len = rte_pktmbuf_pkt_len(p);
	tcp_recved(pcb, len);
	if (len > sizeof(st->req) - st->req_len) {
		/* more queued requests than we keep: refused */
		rte_pktmbuf_free(p);
		http_close(pcb, st);
		return ERR_OK;
	}
	pbuf_copy_partial(p, st->req + st->req_len, len, 0);
	st->req_len += len;
	rte_pktmbuf_free(p);
	http_serve(pcb, st);
	return ERR_OK;
}

static void http_error(void *arg, err_t err)
{
	/* the pcb is gone; only our state is left to release */
	fprintf(stdout, "http: connection error %d\n", err);
	free(arg);
}

static err_t http_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
	struct http_conn *st;

	(void)arg;
	if (err != ERR_OK || pcb == NULL)
		return ERR_VAL;
	st = calloc(1, sizeof(*st));
	if (st == NULL) {
		tcp_abort(pcb);
		return ERR_ABRT;
	}
	tcp_arg(pcb, st);
	tcp_recv(pcb, http_recv);
	tcp_sent(pcb, http_sent);
	tcp_err(pcb, http_error);
	tcp_poll(pcb, http_poll, 1);	/* every 500 ms */
	return ERR_OK;
}

struct tcp_pcb *setup_http_server(int port, size_t content_len)
{
	struct tcp_pcb *pcb;
	size_t i;

	httpbuf = malloc(content_len ? content_len : 1);
	if (httpbuf == NULL)
		return NULL;
	/* a body that says where each byte belongs: 8-byte little-endian
	   block numbers, so a client can tell a misplaced byte */
	for (i = 0; i < content_len; i++)
		httpbuf[i] = (char)((uint64_t)(i / 8) >> (8 * (i % 8)));
	httpdatalen = content_len;
	printf("http content length: %zu bytes\n", httpdatalen);

	pcb = tcp_new();
	if (pcb == NULL)
		return NULL;
	if (tcp_bind(pcb, IP_ANY_TYPE, port) != ERR_OK ||
	    tcp_listen(pcb) != ERR_OK) {
		tcp_close(pcb);
		return NULL;
	}
	/* inherited by every connection; a client that vanished is found
	   after two minutes instead of holding a pcb for good */
	tcp_nagle_disable(pcb);
	tcp_set_keepalive(pcb, 60 * 1000, 20 * 1000, 3);
	tcp_accept(pcb, http_accept);
	return pcb;
}
