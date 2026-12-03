"""HTTP server: ranged and full-body GETs with curl and a raw client,
keep-alive vs /close, concurrency, and malformed requests."""

import socket
import time
import threading

import pytest

import dpip


@pytest.mark.parametrize("path", ["/", "/close"])
@pytest.mark.parametrize("client,host", dpip.PAIRS.values(), ids=dpip.PAIRS.keys())
def test_curl_range(client, host, path):
    assert dpip.curl(host, path, rng="0-0", interface=client) == "206"


def test_range_slice_content(any_host):
    status, headers, body = dpip.http_get(any_host, "/close", rng="100-1123")
    assert status.startswith("HTTP/1.1 206")
    assert headers["content-length"] == "1024"
    assert headers["content-range"] == f"bytes 100-1123/{dpip.HTTP_CONTENT_LEN}"
    assert body == dpip.http_body(100, 1024)


def test_large_range(any_host):
    """A 4MB slice, streamed through the send-buffer backpressure path."""
    n = 4 * dpip.M
    status, headers, body = dpip.http_get(any_host, "/close", rng=f"1000-{1000 + n - 1}")
    assert status.startswith("HTTP/1.1 206")
    assert len(body) == n and body == dpip.http_body(1000, n)


def test_full_body(host):
    """The whole 32MB body."""
    status, headers, body = dpip.http_get(host, "/close")
    assert status.startswith("HTTP/1.1 200")
    assert len(body) == dpip.HTTP_CONTENT_LEN
    assert body == dpip.http_body()


def test_keepalive_two_requests(host):
    """Without /close the server keeps the connection for a second request."""
    s = socket.socket(dpip.family(host), socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect((host, dpip.HTTP_PORT))
    for _ in range(2):
        s.sendall(b"GET / HTTP/1.1\r\nHost: dpip\r\nRange: bytes=0-9\r\n\r\n")
        buf = b""
        while b"\r\n\r\n" not in buf or len(buf.split(b"\r\n\r\n", 1)[1]) < 10:
            buf += s.recv(4096)
        assert buf.startswith(b"HTTP/1.1 206")
        assert buf.endswith(dpip.http_body(0, 10))
    s.close()


def test_concurrent_requests(host):
    errors = []

    def worker(i):
        try:
            code = dpip.curl(host, "/close", rng=f"{i}-{i + 4095}")
            if code != "206":
                errors.append(f"worker {i}: {code}")
        except Exception as e:  # noqa: BLE001
            errors.append(f"worker {i}: {e!r}")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors, errors


@pytest.mark.parametrize("request_bytes", [b"", b"GE", b"\x00\x01\x02", b"POST / HTTP/1.1\r\n\r\n"],
                         ids=["empty", "short", "binary", "post"])
def test_bad_request_closes_connection(request_bytes):
    """Anything that is not a GET is answered with EOF, and the server
    survives it."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect((dpip.DPIP_V4, dpip.HTTP_PORT))
    if request_bytes:
        s.sendall(request_bytes)
    s.shutdown(socket.SHUT_WR)
    assert s.recv(4096) == b""
    s.close()
    assert dpip.curl(dpip.DPIP_V4, "/", rng="0-0") == "206"


def _read_response(s, buf=b""):
    """One response (header and Content-Length body) from s; returns
    (status line, body, what was read past it)."""
    while b"\r\n\r\n" not in buf:
        c = s.recv(4096)
        assert c, f"EOF inside a header: {buf!r}"
        buf += c
    head, _, rest = buf.partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    n = int(next(v for k, _, v in (l.partition(": ") for l in lines[1:])
                 if k.lower() == "content-length"))
    rest = bytearray(rest)
    while len(rest) < n:
        c = s.recv(65536)
        assert c, "EOF inside a body"
        rest += c
    return lines[0], bytes(rest[:n]), bytes(rest[n:])


def _connect(host=dpip.DPIP_V4):
    s = socket.socket(dpip.family(host), socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect((host, dpip.HTTP_PORT))
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return s


def test_request_split_across_segments():
    """A request arriving a few bytes at a time is answered once complete."""
    s = _connect()
    req = b"GET / HTTP/1.1\r\nHost: dpip\r\nRange: bytes=5-14\r\n\r\n"
    for i in range(0, len(req), 7):
        s.sendall(req[i:i + 7])
        time.sleep(0.01)
    status, body, _ = _read_response(s)
    assert status.startswith("HTTP/1.1 206") and body == dpip.http_body(5, 10)
    s.close()


def test_pipelined_requests():
    """Two requests in one segment: two responses, in order."""
    s = _connect()
    s.sendall(b"GET / HTTP/1.1\r\nRange: bytes=8-10\r\n\r\n"
              b"GET / HTTP/1.1\r\nRange: bytes=16-20\r\n\r\n")
    status, body, rest = _read_response(s)
    assert status.startswith("HTTP/1.1 206") and body == dpip.http_body(8, 3)
    status, body, _ = _read_response(s, rest)
    assert status.startswith("HTTP/1.1 206") and body == dpip.http_body(16, 5)
    s.close()


def test_half_closed_client_gets_whole_response():
    """A client that shuts down writing right after its request still gets
    all of it (4MB, far more than a send buffer), then EOF."""
    s = _connect()
    s.sendall(b"GET / HTTP/1.1\r\nRange: bytes=0-4194303\r\n\r\n")
    s.shutdown(socket.SHUT_WR)
    status, body, rest = _read_response(s)
    assert status.startswith("HTTP/1.1 206") and body == dpip.http_body(0, 4 * dpip.M)
    assert rest == b"" and s.recv(1) == b""
    s.close()


@pytest.mark.parametrize("rng,code,length", [
    ("-10", "206", 10),                       # the last 10 bytes
    (f"{dpip.HTTP_CONTENT_LEN}-", "416", 0),  # past the end
    ("18446744073709551616-", "200", None),   # overflows: ignored
    ("0-1,5-6", "200", None),                 # several ranges: ignored
], ids=["suffix", "unsatisfiable", "overflow", "list"])
def test_range_forms(rng, code, length):
    s = _connect()
    s.sendall(f"GET /close HTTP/1.1\r\nRange: bytes={rng}\r\n\r\n".encode())
    s.shutdown(socket.SHUT_WR)
    buf = bytearray()   # not bytes: 32 MB of "+=" copies it all every time
    while True:
        c = s.recv(65536)
        if not c:
            break
        buf += c
    s.close()
    assert buf.startswith(f"HTTP/1.1 {code}".encode()), buf[:64]
    body = buf.partition(b"\r\n\r\n")[2]
    assert len(body) == (dpip.HTTP_CONTENT_LEN if length is None else length)
    if len(body) != 0:
        assert body == dpip.http_body(dpip.HTTP_CONTENT_LEN - len(body))
