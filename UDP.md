# UDP support rework

This document describes the UDP-related changes in `udp.diff` (files:
`src/core.c`, `src/core.h`, `src/lib_proxando.c`, `src/main.c`,
`src/common.h`, plus a small `src/allocator_thread.c` fix).

## Goal

Make UDP proxying work **by default** for normal `SOCK_DGRAM` sockets —
no `--udp` switch — while keeping TCP completely unaffected, and fix the
correctness bugs in the SOCKS5 UDP relay path (remote-DNS targets,
per-`sendto()` destinations, relay lifecycle).

## `--udp` removed

- `src/main.c`: the `--udp` flag, `force_udp` variable and
  `PROXYCHAINS_FORCE_UDP` env export are gone; usage text updated.
- `src/common.h`: `PROXYCHAINS_FORCE_UDP_ENV_VAR` removed.
- `src/lib_proxando.c`: every `proxychains_force_udp_mode` reference was
  removed. SOCKS5 `UDP ASSOCIATE` is now selected **only** by
  `socket_type == SOCK_DGRAM` in `core.c` (`tunnel_to()` command choice,
  UDP-associate reply parsing, and the `connect_proxy_chain()` branch).
  TCP `connect()` always takes the normal chain path and ends in
  `dup2(ns, sock)`.
- The old nmap-oriented hacks (fake `getuid/geteuid/getgid/getegid`,
  `SOCK_RAW`→`SOCK_DGRAM` conversion, AF_PACKET/AF_NETLINK passthrough,
  fake netlink routes, fake raw `recvmsg` replies) are no longer enabled
  by `--udp`. They are gated behind `PROXYCHAINS_NMAP_COMPAT=1`
  (`proxychains_nmap_compat_mode`) and are off by default.

## Remote-DNS target preservation

With `proxy_dns`, names resolve to fake IPs in `remote_dns_subnet`
(default `224.x.x.x`). UDP previously stored only the fake IP, so the
SOCKS5 UDP header could not carry the real hostname.

- `src/core.h`: `udp_relay_data` gained `target_hostname[256]` and
  `target_hostname_len` — the DNS name is saved alongside the fake-IP
  target when the relay is created.
- `src/core.c`: `save_udp_relay_info()` /
  `update_udp_relay_target()` accept and store the hostname; new
  mutex-safe accessors `get_udp_relay_info_copy()` and
  `get_udp_relay_info_at()` replace direct pointer access to the shared
  `udp_relays[64]` array (previously a data race / fd-reuse hazard).

## SOCKS5 UDP header encoding

- `src/lib_proxando.c`: new helpers around line ~1159:
  - `UDP_SOCKS5_MAX_HEADER` (262) bounds header parsing/allocation.
  - `udp_target_port_be()` extracts the port in network byte order.
  - `udp_relay_send_packet()` builds the full UDP request
    (`RSV(2) FRAG(1) ATYP ADDR PORT DATA`) supporting **ATYP=domain**
    (hostname), ATYP=IPv4 and ATYP=IPv6, then sends it to the relay
    address using the saved `exact_relay_port` (the port the SOCKS5
    server actually returned, not a re-derivation).
- `recvfrom()` now parses all three ATYP forms; for ATYP=domain it
  returns the saved target sockaddr to the application (a domain cannot
  be represented as `sockaddr`).

## Send/recv paths

- `sendto()`:
  - connected UDP socket → packet built from the stored relay
    target/hostname;
  - unconnected `dest_addr` → `connect()` is used to create/update the
    association, then the datagram is sent through the relay. **No direct
    fallback**: remote UDP can no longer bypass the proxy.
  - localnet targets still go direct via `true_sendto()`.
- `write()`/`send()`/`read()`/`recv()` redirect to `sendto`/`recvfrom`
  only when `relay.client_sock == fd`.
- `sendmsg()`: UDP iovecs are concatenated into a single datagram
  (`udp_sendmsg_via_sendto()`) so datagram semantics are preserved;
  `msg_name` targets go through `connect()` first; non-IP families fall
  through to the real `sendmsg`.
- `recvmsg()`: UDP relay responses are received via `recvfrom()` and
  scattered across `msg_iov` correctly for multi-iovec callers.

## Relay lifecycle / fd reuse

- `close()`: closing the UDP client socket now also closes the SOCKS5
  TCP control socket (it was previously leaked on purpose, but never
  reclaimed); closing the control socket drops the relay entry.
- `close_range()`: iterates the relay table and drops any association
  whose client **or** control fd is in the range, closing the outside
  endpoint only when needed — safe against fd reuse.
- `core.c` UDP branch: `release_busy(pd, proxy_count)` is called before
  `select_proxy()`. Without it, a proxy left in `BUSY_STATE` by a prior
  TCP `CONNECT` made the next UDP `ASSOCIATE` fail with
  `!!!need more proxies!!!` — this was the mixed TCP+UDP bug.

## Incidental fix

- `src/allocator_thread.c`: `wait_data()` uses `poll()` instead of
  `select()` — Firefox's seccomp sandbox kills `select(2)` (syscall 23),
  crashing sandboxed children that resolve remote-DNS fake IPs.
- Same file: comment documenting that the fake-IP table is append-only,
  `MAP_SHARED`, and grows unboundedly with distinct hostnames.

## Tests (`tests/`)

- `socks5_udp_echo_server.c` — mock SOCKS5 server (CONNECT echo +
  UDP ASSOCIATE echo, logs targets).
- `test_udp.c` — connected UDP, unconnected `sendto`/`recvfrom`,
  `sendmsg`/`recvmsg` iovecs.
- `test_mixed.c` — TCP then UDP on the same host (regression for the
  BUSY_STATE bug).
- `proxychains_test.conf` + `run_tests.sh` — `strict_chain` +
  `proxy_dns` against the mock server; asserts the proxy sees
  `ATYP=domain test.local`.

Result: `UDP TESTS PASSED`, `MIXED TESTS PASSED`,
`ALL TESTS PASSED` — TCP uses CONNECT, UDP uses ASSOCIATE, and the
hostname (not the fake IP) reaches the proxy.

## AF_INET6 / QUIC fixes (follow-up)

Three bugs combined to break QUIC clients that use `AF_INET6` dual-stack
UDP sockets (e.g. aioquic 1.2.0, which forces `socket(AF_INET6)` +
`IPV6_V6ONLY=0` and sends to `::ffff:a.b.c.d`):

1. **`recvfrom()` returned the wrong sockaddr family.** `src_addr` was
   always built from the SOCKS5 ATYP (`sockaddr_in` for IPv4/domain
   targets) regardless of the socket's domain. On an `AF_INET6` socket a
   16-byte `sockaddr_in` is invalid; CPython then derived a `::` peer
   address and the client "migrated" into the void. Now `src_addr` is
   normalized to the socket's family (`SO_DOMAIN`): `AF_INET6` sockets
   always get `sockaddr_in6` with IPv4 targets as `::ffff:a.b.c.d`.
2. **`proxy_getaddrinfo()` ignored `hints->ai_family`.** It always
   returned `AF_INET`, even for `AF_INET6` queries, so per-packet hostname
   resolution on v6 sockets produced `::` destinations. Now `AF_INET6`
   name queries return the address as IPv4-mapped IPv6
   (`::ffff:224.x.x.x`); `connect()`'s `is_v4inv6()` maps it back, so the
   remote-DNS hostname is preserved.
3. **`::` (in6addr_any) destinations were proxied.** `connect()` now
   rejects all-zero `sin6_addr` with `ECONNREFUSED`, matching the existing
   `0.0.0.0` IPv4 check. `sendto()`/`sendmsg()` are covered since they
   route through `connect()`.

Regression coverage: `tests/test_udp.c` gained an `AF_INET6` phase
(`getaddrinfo(AF_INET6)` family, connect/send/recv echo,
`sockaddr_in6`/`::ffff:` `src_addr` assertions) and a `::` rejection
check. `tests/run_tests.sh` → `ALL TESTS PASSED`.

## `sendmmsg`/`recvmmsg` hooks (Firefox QUIC fix)

Firefox's QUIC stack (Necko/nsUDPSocket) sends via `sendmsg` but
**receives via `recvmmsg`**, which was not interposed. It therefore got
raw SOCKS5-framed datagrams (10-byte header + payload), dropped every
packet as invalid QUIC, and fell back to TCP after the handshake
timeout. A proxando debug log (`PROXYCHAINS_DEBUG_MODE=1`) showed the
UDP socket getting `connect`/`sendto`/`sendmsg` calls but zero
`recvfrom`/`recvmsg` calls in the entire run.

Changes in `src/lib_proxando.c`:

- New `sendmmsg`/`recvmmsg` hooks (glibc-only, `SETUP_SYM_OPTIONAL`).
  Non-`SOCK_DGRAM` sockets pass through to the real symbols.
  - `sendmmsg`: loops `sendmsg()` per `mmsghdr` — `sendmsg()` already
    routes UDP through the relay and non-UDP correctly.
  - `recvmmsg`: loops `recvmsg()` per `mmsghdr` (which delegates to
    `recvfrom()` and strips the SOCKS5 header). The first message may
    block; subsequent ones use `MSG_DONTWAIT` to drain only queued
    datagrams unless `MSG_WAITFORONE` is set.
- `recvfrom()` now honors `MSG_DONTWAIT` **and the socket's own
  `O_NONBLOCK` flag**: on a non-blocking socket it does a single
  non-blocking `true_recvfrom` attempt and returns `EAGAIN` immediately.
  Previously it always polled up to 10 s, which stalled non-blocking
  event loops (Firefox QUIC reads via `recv()` on a non-blocking
  socket — every empty read blocked the socket thread for up to 10 s,
  serializing the handshake until timeout). The poll loop now only runs
  for genuinely blocking sockets.

Known approximation: `recvmmsg`'s `timeout` argument is not precisely
honored — the underlying `recvfrom()` poll is capped at 10 s per call.

Regression coverage: `tests/test_udp.c` phase 6 sends two datagrams via
`sendmmsg` and reads them back via `recvmmsg`, asserting payloads and
`msg_len`; phase 7 asserts `recv()` on a non-blocking socket returns
`EAGAIN` immediately.

## Usage

```bash
./proxando -f <config> <program> [args]   # UDP works, no flag needed
PROXYCHAINS_NMAP_COMPAT=1 ./proxando ...  # only if you want old nmap hacks
```

Note: UDP still requires the SOCKS5 proxy to support `UDP ASSOCIATE`,
and ICMP-unreachable semantics are not available over SOCKS5 (scan-like
apps see timeouts, not "closed").
