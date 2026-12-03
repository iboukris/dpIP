"""IP forwarding: a frame handed to dpip's MAC with a destination that is
not dpip's is routed back out (router on a stick) with TTL - 1."""

import os
import socket
import struct

import pytest

import dpip

FOREIGN_V4, FOREIGN_V6 = "10.200.0.9", "fc00:9::9"


def _listener(addr, port, recv_ttl, timeout=5):
    s = socket.socket(dpip.family(addr), socket.SOCK_DGRAM)
    if recv_ttl:
        if ":" in addr:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVHOPLIMIT, 1)
        else:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTTL, 1)
    s.bind((addr, port))
    s.settimeout(timeout)
    return s


def _ttl(anc):
    return [struct.unpack("i", c[2][:4])[0] for c in anc
            if c[1] in (socket.IP_TTL, socket.IPV6_HOPLIMIT)]


def test_forward_ipv4_hairpin():
    """Source is a foreign address; destination is our second address, so
    the forwarded packet comes back to us with TTL decremented."""
    lst = _listener(dpip.CLIENT2_V4, 9999, recv_ttl=True)
    payload = os.urandom(200)
    dpip.send_frame(dpip.ipv4_packet(17, dpip.udp_datagram(40000, 9999, payload),
                                     src=FOREIGN_V4, dst=dpip.CLIENT2_V4))
    data, anc, _, addr = lst.recvmsg(65535, 64)
    lst.close()
    assert data == payload
    assert addr[0] == FOREIGN_V4
    assert _ttl(anc) == [63], anc


def test_forward_ipv6_hairpin():
    lst = _listener(dpip.CLIENT2_V6, 9999, recv_ttl=True)
    payload = os.urandom(200)
    udp = dpip.udp_datagram(40000, 9999, payload, FOREIGN_V6, dpip.CLIENT2_V6)
    dpip.send_frame(dpip.ipv6_packet(17, udp, src=FOREIGN_V6, dst=dpip.CLIENT2_V6))
    data, anc, _, addr = lst.recvmsg(65535, 64)
    lst.close()
    assert data == payload
    assert addr[0] == FOREIGN_V6
    assert _ttl(anc) == [63], anc


def test_forward_fragments():
    """Fragments are forwarded as they are; the receiver reassembles."""
    lst = _listener(dpip.CLIENT2_V4, 9997, recv_ttl=False)
    payload = os.urandom(5000)
    pkt = dpip.ipv4_packet(17, dpip.udp_datagram(40000, 9997, payload),
                           src=FOREIGN_V4, dst=dpip.CLIENT2_V4, ident=77)
    for frag in reversed(dpip.ipv4_fragments(pkt)):
        dpip.send_frame(frag)
    data, addr = lst.recvfrom(65535)
    lst.close()
    assert data == payload and addr[0] == FOREIGN_V4


def test_forward_ttl_expired_is_not_delivered():
    lst = _listener(dpip.CLIENT2_V4, 9998, recv_ttl=False, timeout=1)
    dpip.send_frame(dpip.ipv4_packet(17, dpip.udp_datagram(40000, 9998, b"x" * 20),
                                     src=FOREIGN_V4, dst=dpip.CLIENT2_V4, ttl=1))
    with pytest.raises(socket.timeout):
        lst.recvfrom(65535)
    lst.close()
