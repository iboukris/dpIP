#!/usr/bin/env python3
"""Backend echo server used behind dpip's TCP/UDP proxies.

TCP: read a connection to EOF, then send everything back and close.
UDP: send each datagram back to its sender.
"""

import argparse
import socket


def serve_tcp(address, port):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((address, port))
    srv.listen(8)
    while True:
        conn, _ = srv.accept()
        data = bytearray()
        while True:
            chunk = conn.recv(1 << 20)
            if not chunk:
                break
            data += chunk
        conn.sendall(data)
        conn.close()


def serve_udp(address, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((address, port))
    while True:
        data, addr = sock.recvfrom(65535)
        sock.sendto(data, addr)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--tcp", action="store_true", help="TCP (default UDP)")
    ap.add_argument("--address", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=7070)
    a = ap.parse_args()
    (serve_tcp if a.tcp else serve_udp)(a.address, a.port)
