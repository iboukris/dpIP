#!/bin/bash
# Integration test runner: private network namespace, dpip_app on a TAP,
# packet capture, pytest.  Needs no root: re-execs under unshare.
#
#   bash tests/run.sh            # everything
#   bash tests/run.sh -k netem   # extra args go to pytest
#
# DPIP_TCP_CC picks dpip_app's congestion control; DPIP_TEST_SACK=0 turns
# SACK off on the kernel side, so dpip runs NewReno instead of RACK-TLP;
# DPIP_CKSUM_OFFLOAD=0 has the stack compute and verify every checksum;
# DPIP_LCORE is the core dpip_app polls on (default 1).
set -e

if [ -z "${_IN_NS:-}" ]; then
    export _IN_NS=1
    exec unshare --user --net -r --mount -- bash "$0" "$@"
fi

TOP="$(dirname "$(dirname "$(readlink -f "$0")")")"
TESTDIR="${TESTDIR:-$TOP/tests/temp}"
APP="$TOP/dpip_app"
TAP=dpip0

mkdir -p "$TESTDIR"
ip link set lo up
mount -t tmpfs tmpfs /var/run      # DPDK runtime dir, private to this ns
mkdir -p /var/run/dpdk

# dpip_app configuration (see example/main.c)
export DPIP_IP4_ADDR=10.123.0.1 DPIP_IP4_MASK=255.255.255.0 DPIP_IP4_GW=10.123.0.2
export DPIP_IP6_ADDR=fc00:1::1
export HTTP_PORT=80 CONTENT_LEN=33554432
export TCP_ECHO_PORT=6060
export TCP_PROXY_PORT=6767 TCP_PROXY_TARGET=10.123.0.3 TCP_PROXY_TARGET_PORT=7070
export UDP_PROXY_PORT=6868 UDP_PROXY_TARGET=10.123.0.3 UDP_PROXY_TARGET_PORT=7070
export DPIP_FORWARD=1 DPIP_MAX_PCBS=4096
# the TAP PMD emulates checksum offload: the device side of it gets tested
export DPIP_CKSUM_OFFLOAD=${DPIP_CKSUM_OFFLOAD:-1}
export DPIP_VLAN_ID=100 DPIP_VLAN_IP4_ADDR=10.123.100.1 DPIP_VLAN_IP4_MASK=255.255.255.0
export DPIP_VLAN_IP6_ADDR=fc00:100::1


cleanup() {
    [ -n "${PCAP_PID:-}" ] && kill -TERM "$PCAP_PID" 2>/dev/null
    [ -n "${APP_PID:-}" ] && kill -TERM "$APP_PID" 2>/dev/null   # prints stats on exit
    wait 2>/dev/null
}
trap cleanup EXIT INT TERM

"$APP" -l "${DPIP_LCORE:-1}" --vdev=net_tap0,iface=$TAP --no-pci --no-huge --no-shconf \
    --log-level=dpip:debug --log-timestamp -- > "$TESTDIR/dpip_app.log" 2>&1 &
APP_PID=$!
export DPIP_APP_PID=$APP_PID

for i in $(seq 1 50); do
    if ip link show $TAP >/dev/null 2>&1 && grep -q -- "-- servers started --" "$TESTDIR/dpip_app.log"; then
        break
    fi
    kill -0 $APP_PID 2>/dev/null || break
    sleep 0.1
done
if ! grep -q -- "-- servers started --" "$TESTDIR/dpip_app.log"; then
    echo "ERROR: dpip_app did not start:"; cat "$TESTDIR/dpip_app.log"; exit 1
fi

# Kernel side of the TAP: two client addresses per family.
ip link set dev $TAP address 72:d2:12:44:24:84
ip link set $TAP up
ip addr add dev $TAP 10.123.0.2/24
ip addr add dev $TAP 10.123.0.3/24
ip -6 addr add dev $TAP fc00:1::2/64 nodad
ip -6 addr add dev $TAP fc00:1::3/64 nodad
# VLAN 100 sub-interface, matching dpip's DPIP_VLAN_* netif
ip link add link $TAP name $TAP.100 type vlan id 100
ip addr add dev $TAP.100 10.123.100.2/24
ip -6 addr add dev $TAP.100 fc00:100::2/64 nodad
ip link set $TAP.100 up
# forwarding tests hairpin packets through dpip back to us
sysctl -q -w net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.$TAP.rp_filter=0
sysctl -q -w net.ipv4.tcp_sack="${DPIP_TEST_SACK:-1}"
# what dpip sends can be impaired too: the netem_tx fixture redirects the
# TAP's ingress through ifb0 and puts netem there
ip link add ifb0 type ifb
ip link set ifb0 up

# -Z root: inside the user namespace tcpdump cannot drop to its own user.
tcpdump -Z root -i $TAP -s 256 -U -w "$TESTDIR/$TAP.pcap" >/dev/null 2>&1 &
PCAP_PID=$!

set +e
PYTHONUNBUFFERED=1 pytest "$TOP/tests" "$@" 2>&1 | tee "$TESTDIR/pytest.log"
RC="${PIPESTATUS[0]}"

# orderly shutdown: the app returns every mbuf to the pool, or it leaks
kill -TERM "$APP_PID" 2>/dev/null
wait "$APP_PID" 2>/dev/null
APP_RC=$?
APP_PID=
INUSE=$(sed -n 's/^mbuf pool in use: \([0-9]*\) \/.*/\1/p' "$TESTDIR/dpip_app.log" | tail -1)
if [ "$INUSE" != "0" ]; then
    echo "ERROR: dpip_app exited with ${INUSE:-?} mbufs still in use (leak); see $TESTDIR/dpip_app.log"
    exit 1
fi
PCBS=$(sed -n 's/^control blocks in use: \([0-9]*\) \/.*/\1/p' "$TESTDIR/dpip_app.log" | tail -1)
if [ "$PCBS" != "0" ]; then
    echo "ERROR: dpip_app exited with ${PCBS:-?} control blocks still allocated (leak); see $TESTDIR/dpip_app.log"
    exit 1
fi
# a sanitizer report on the way out, or a crash in the teardown
if [ "$APP_RC" != "0" ]; then
    echo "ERROR: dpip_app exited with status $APP_RC; see $TESTDIR/dpip_app.log"
    exit 1
fi
exit "$RC"
