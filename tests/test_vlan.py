"""802.1Q specifics.  Service over the VLAN sub-interface itself is covered
by every test that takes the any_host fixture."""

import socket

import dpip


def _echo_reply(src, dst, vlan=None, timeout=1):
    """Ping dst from src in a hand-built frame (tagged when vlan is given);
    return whether dst's echo reply reached a raw socket bound to src."""
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.bind((src, 0))
    s.settimeout(timeout)
    dpip.send_frame(dpip.ipv4_packet(1, dpip.icmp_echo(), src=src, dst=dst), vlan=vlan)
    try:
        while True:   # a raw socket sees every ICMP packet, not only ours
            pkt = s.recv(65535)
            if socket.inet_ntoa(pkt[12:16]) == dst and pkt[20] == 0:
                return True
    except socket.timeout:
        return False
    finally:
        s.close()


def test_right_tag_answered():
    assert _echo_reply(dpip.CLIENT_VLAN_V4, dpip.DPIP_VLAN_V4, vlan=100)


def test_unknown_vlan_dropped():
    assert not _echo_reply(dpip.CLIENT_VLAN_V4, dpip.DPIP_VLAN_V4, vlan=200)


def test_untagged_frame_to_vlan_address():
    """Weak host model: the untagged interface accepts a packet for the VLAN
    address; the reply follows the route to the sender, untagged."""
    assert _echo_reply(dpip.CLIENT1_V4, dpip.DPIP_VLAN_V4, timeout=2)
