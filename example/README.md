# dpip_app

The reference application, and the server side of the integration tests. `main.c` opens port 0
(exactly one port must be available), configures the stack from environment variables, starts the
servers, prints `-- servers started --` and polls until SIGINT, SIGTERM or SIGQUIT. It then tears
the stack down and prints what is still allocated. The exit status is 0 only if nothing is.

## Servers

- `http_server.c`: `GET` with a `Range` header answers 206, without it the whole body; keep-alive.
  `GET /close` closes after the response. `GET /tcpinfo` answers with the connection's own
  `tcp_get_info()`, one `name value` per line. Anything else closes the connection. The body is
  `CONTENT_LEN` bytes of 8-byte little-endian block numbers.
- `tcp_echo_server.c`: echoes, with backpressure: a client that does not read is not read from.
- `tcp_proxy_server.c`: one backend connection per client, relayed both ways, half-close included.
- `udp_proxy_server.c`: a forwarding pcb per client datagram, released when the reply is relayed or
  after 2 s.
- `raw_echo_server.c`: IP protocol 253 over IPv4 and IPv6; always started.

## Try it on a TAP device

```
make BUILD=release
sudo env DPIP_IP4_ADDR=10.0.0.1 DPIP_IP4_MASK=255.255.255.0 DPIP_IP4_GW=10.0.0.2 \
    DPIP_IP6_ADDR=fc00::1 HTTP_PORT=80 CONTENT_LEN=1048576 TCP_ECHO_PORT=7 \
    TCP_PROXY_PORT=8080 TCP_PROXY_TARGET=10.0.0.2 TCP_PROXY_TARGET_PORT=80 \
    UDP_PROXY_PORT=5353 UDP_PROXY_TARGET=10.0.0.2 UDP_PROXY_TARGET_PORT=53 \
    ./dpip_app -l 1 --vdev=net_tap0,iface=dpip0 --no-pci --no-huge
```

Then, from another terminal, the kernel's side of the TAP:

```
sudo ip addr add 10.0.0.2/24 dev dpip0
sudo ip -6 addr add fc00::2/64 dev dpip0 nodad
sudo ip link set dpip0 up
ping -c 2 10.0.0.1
curl -r 0-15 http://10.0.0.1/ | od -t x1
curl http://10.0.0.1/tcpinfo
```

On a NIC, drop `--vdev` and `--no-pci` and give EAL the device as usual. `--log-level=dpip:info`
adds the protocol counters at shutdown, `--log-level=dpip:debug` the stack's traces.

## Configuration

Required:

- `DPIP_IP4_ADDR`, `DPIP_IP4_MASK`, `DPIP_IP4_GW`: IPv4 address, netmask, gateway.
- `DPIP_IP6_ADDR`: static IPv6 address. A link-local one is always added.
- `HTTP_PORT`, `TCP_ECHO_PORT`: the HTTP and TCP echo servers.
- `TCP_PROXY_PORT`, `TCP_PROXY_TARGET`, `TCP_PROXY_TARGET_PORT`: the TCP proxy and its backend.
- `UDP_PROXY_PORT`, `UDP_PROXY_TARGET`, `UDP_PROXY_TARGET_PORT`: the UDP proxy and its backend.

Optional:

- `CONTENT_LEN`: HTTP body size in bytes (default 1).
- `DPIP_FORWARD`: non-zero turns IP forwarding on.
- `DPIP_CKSUM_OFFLOAD`: 0 keeps checksums in software. By default the port computes the IPv4, TCP
  and UDP checksums it can.
- `DPIP_MAX_PCBS`: `max_control_blocks` (default 16384).
- `DPIP_TCP_CC`: congestion control of every connection: `cubic` (default), `reno`, `bbr`.
- `DPIP_VLAN_ID`: adds an 802.1Q sub-interface. `DPIP_VLAN_IP4_ADDR`, `DPIP_VLAN_IP4_MASK` and
  `DPIP_VLAN_IP6_ADDR` are then required.

A missing variable or a bad value (an address that does not parse, a port outside 1..65535, a VLAN
id above 4094) aborts startup.

## Limits

It is a test tool. One mbuf pool serves RX, the stack and every connection's buffers, so a dozen
clients that write and never read can empty it (see `TODO`).
