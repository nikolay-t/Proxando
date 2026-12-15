#!/bin/sh
# Local end-to-end test for proxando's UDP relay using a mock SOCKS5 server.
#
# What it verifies:
#   - TCP CONNECT still works (no UDP hijack of SOCK_STREAM sockets)
#   - SOCK_DGRAM connect/send/recv goes through SOCKS5 UDP ASSOCIATE
#   - unconnected sendto()/recvfrom() works
#   - sendmsg()/recvmsg() preserve datagram semantics across iovecs
#   - proxy_dns fake IPs are sent to the proxy as ATYP=domain (hostname
#     preservation), visible as "SRV: ... target=test.local" in the server log
#
# Usage: tests/run_tests.sh   (from the repository root)
set -u
cd "$(dirname "$0")/.." || exit 1

SRV_LOG=$(mktemp /tmp/prox_socks5_XXXX.log)
SRV_PID=""
cleanup() {
        [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null
        rm -f "$SRV_LOG"
}
trap cleanup EXIT

echo "== building =="
cc -Wall -O0 -g -o tests/socks5_udp_echo_server tests/socks5_udp_echo_server.c -lpthread || exit 1
cc -Wall -O0 -g -o tests/test_udp tests/test_udp.c || exit 1
cc -Wall -O0 -g -o tests/test_mixed tests/test_mixed.c || exit 1

echo "== starting mock SOCKS5 server =="
./tests/socks5_udp_echo_server 2>"$SRV_LOG" &
SRV_PID=$!
sleep 0.5
kill -0 "$SRV_PID" 2>/dev/null || { echo "server failed to start"; cat "$SRV_LOG"; exit 1; }

HOST=test.local
PORT=53
FAILED=0

echo "== test_udp (connected / sendto / sendmsg) =="
./proxando -f tests/proxychains_test.conf ./tests/test_udp "$HOST" "$PORT" || FAILED=1

echo "== test_mixed (TCP + UDP on same host) =="
./proxando -f tests/proxychains_test.conf ./tests/test_mixed "$HOST" "$PORT" || FAILED=1

echo "== checking proxy-side log =="
cat "$SRV_LOG"
# The mock server must have seen the hostname (ATYP=domain), not the fake IP.
if grep -q "target=test.local" "$SRV_LOG"; then
        echo "PASS: proxy received domain target test.local"
else
        echo "FAIL: proxy did not receive domain target test.local"
        FAILED=1
fi
# TCP CONNECT must have been used for the TCP phase (not UDP ASSOCIATE).
if grep -q "SRV: connect target=test.local" "$SRV_LOG"; then
        echo "PASS: TCP used CONNECT"
else
        echo "FAIL: no TCP CONNECT seen by proxy"
        FAILED=1
fi
if grep -q "SRV: udp-associate target=test.local" "$SRV_LOG"; then
        echo "PASS: UDP used ASSOCIATE"
else
        echo "FAIL: no UDP ASSOCIATE seen by proxy"
        FAILED=1
fi

echo
if [ "$FAILED" -eq 0 ]; then
        echo "ALL TESTS PASSED"
else
        echo "TESTS FAILED"
fi
exit "$FAILED"
