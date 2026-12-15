/* UDP client test for proxando.
 *
 * Exercises the SOCKS5 UDP relay paths that Scope B changed:
 *   1. connected UDP socket: connect() + send() + recv()
 *   2. unconnected UDP socket: sendto() with explicit destination + recvfrom()
 *   3. sendmsg()/recvmsg() with multiple iovecs (datagram must stay atomic)
 *
 * Usage: test_udp <host> <port>
 * Run under: proxando -f tests/proxychains_test.conf ./tests/test_udp test.local 53
 * The SOCKS5 echo server must be running (see run_tests.sh).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netdb.h>

static int failures = 0;

#define CHECK(cond, msg) do { \
        if (cond) { printf("PASS: %s\n", msg); } \
        else { printf("FAIL: %s (%s)\n", msg, strerror(errno)); failures++; } \
} while (0)

static void set_timeout(int fd) {
        struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

static struct addrinfo *resolve_udp(const char *host, const char *port) {
        struct addrinfo hints = {0}, *res = NULL;
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;
        int e = getaddrinfo(host, port, &hints, &res);
        if (e != 0) {
                fprintf(stderr, "getaddrinfo(%s): %s\n", host, gai_strerror(e));
                exit(2);
        }
        return res;
}

static int phase_connected(const char *host, const char *port) {
        printf("--- phase 1: connected UDP (connect/send/recv) ---\n");
        struct addrinfo *res = resolve_udp(host, port);
        int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (fd < 0) { perror("socket"); return -1; }
        set_timeout(fd);

        const char *payload = "PROXANDO-UDP-CONNECTED";
        int ok = connect(fd, res->ai_addr, res->ai_addrlen) == 0;
        CHECK(ok, "connect() on SOCK_DGRAM");
        if (!ok) { close(fd); freeaddrinfo(res); return -1; }

        ssize_t n = send(fd, payload, strlen(payload), 0);
        CHECK(n == (ssize_t)strlen(payload), "send()");

        char buf[256] = {0};
        n = recv(fd, buf, sizeof(buf) - 1, 0);
        CHECK(n > 0 && memcmp(buf, payload, strlen(payload)) == 0,
              "recv() echo matches");

        close(fd);
        freeaddrinfo(res);
        return 0;
}

static int phase_unconnected(const char *host, const char *port) {
        printf("--- phase 2: unconnected UDP (sendto/recvfrom) ---\n");
        struct addrinfo *res = resolve_udp(host, port);
        int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (fd < 0) { perror("socket"); return -1; }
        set_timeout(fd);

        const char *payload = "PROXANDO-UDP-SENDTO";
        ssize_t n = sendto(fd, payload, strlen(payload), 0,
                           res->ai_addr, res->ai_addrlen);
        CHECK(n == (ssize_t)strlen(payload), "sendto()");

        char buf[256] = {0};
        struct sockaddr_storage src;
        socklen_t srclen = sizeof(src);
        n = recvfrom(fd, buf, sizeof(buf) - 1, 0,
                     (struct sockaddr *)&src, &srclen);
        CHECK(n > 0 && memcmp(buf, payload, strlen(payload)) == 0,
              "recvfrom() echo matches");
        CHECK(src.ss_family == res->ai_family, "recvfrom() src family matches target");

        close(fd);
        freeaddrinfo(res);
        return 0;
}

static int phase_sendmsg(const char *host, const char *port) {
        printf("--- phase 3: sendmsg/recvmsg with iovecs ---\n");
        struct addrinfo *res = resolve_udp(host, port);
        int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (fd < 0) { perror("socket"); return -1; }
        set_timeout(fd);

        /* create the relay association first via connect() */
        if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
                perror("connect for sendmsg phase");
                close(fd); freeaddrinfo(res); return -1;
        }

        const char *p1 = "PROXANDO-UDP-";
        const char *p2 = "SENDMSG";
        struct iovec iov[2] = {
                { .iov_base = (void *)p1, .iov_len = strlen(p1) },
                { .iov_base = (void *)p2, .iov_len = strlen(p2) },
        };
        struct msghdr msg = {0};
        msg.msg_iov = iov;
        msg.msg_iovlen = 2;

        ssize_t n = sendmsg(fd, &msg, 0);
        CHECK(n == (ssize_t)(strlen(p1) + strlen(p2)), "sendmsg() iovecs");

        char buf[256] = {0};
        struct iovec riov[2] = {
                { .iov_base = buf, .iov_len = 16 },
                { .iov_base = buf + 16, .iov_len = sizeof(buf) - 16 },
        };
        struct msghdr rmsg = {0};
        rmsg.msg_iov = riov;
        rmsg.msg_iovlen = 2;
        n = recvmsg(fd, &rmsg, 0);
        const char *expect = "PROXANDO-UDP-SENDMSG";
        CHECK(n == (ssize_t)strlen(expect) && memcmp(buf, expect, strlen(expect)) == 0,
              "recvmsg() echo matches across iovecs");

        close(fd);
        freeaddrinfo(res);
        return 0;
}

/* AF_INET6 dual-stack socket (like aioquic): getaddrinfo(AF_INET6) must
 * return a sockaddr_in6 (::ffff:v4), and recvfrom must return an
 * sockaddr_in6 peer, not a sockaddr_in that is only valid for IPv4 sockets. */
static int phase_connected_v6(const char *host, const char *port) {
        printf("--- phase 4: AF_INET6 socket (v4-mapped) ---\n");
        struct addrinfo hints = {0}, *res = NULL;
        hints.ai_family = AF_INET6;
        hints.ai_socktype = SOCK_DGRAM;
        int e = getaddrinfo(host, port, &hints, &res);
        CHECK(e == 0 && res, "getaddrinfo(AF_INET6) succeeds");
        if (e != 0 || !res) { if (res) freeaddrinfo(res); return -1; }
        CHECK(res->ai_family == AF_INET6, "getaddrinfo(AF_INET6) returns AF_INET6");

        int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (fd < 0) { perror("socket(AF_INET6)"); freeaddrinfo(res); return -1; }
        set_timeout(fd);

        const char *payload = "PROXANDO-UDP-V6";
        int ok = connect(fd, res->ai_addr, res->ai_addrlen) == 0;
        CHECK(ok, "connect() on AF_INET6 SOCK_DGRAM");
        if (!ok) { close(fd); freeaddrinfo(res); return -1; }

        ssize_t n = send(fd, payload, strlen(payload), 0);
        CHECK(n == (ssize_t)strlen(payload), "send() su socket v6");

        char buf[256] = {0};
        struct sockaddr_storage src;
        socklen_t srclen = sizeof(src);
        n = recvfrom(fd, buf, sizeof(buf) - 1, 0,
                     (struct sockaddr *)&src, &srclen);
        CHECK(n > 0 && memcmp(buf, payload, strlen(payload)) == 0,
              "recvfrom() echo su socket v6");
        CHECK(src.ss_family == AF_INET6, "recvfrom() src_addr e' sockaddr_in6");
        if (src.ss_family == AF_INET6) {
                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&src;
                CHECK(sin6->sin6_addr.s6_addr[10] == 0xff &&
                      sin6->sin6_addr.s6_addr[11] == 0xff,
                      "recvfrom() src e' IPv4-mapped (::ffff:)");
        }

        close(fd);
        freeaddrinfo(res);
        return 0;
}

/* :: (in6addr_any) is not a valid destination: it must fail, not be
 * forwarded to the proxy. */
static int phase_unspecified_v6(void) {
        printf("--- phase 5: reject :: destination ---\n");
        int fd = socket(AF_INET6, SOCK_DGRAM, 0);
        if (fd < 0) { perror("socket(AF_INET6)"); return -1; }
        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(443);
        int r = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
        CHECK(r == -1, "connect() a :: fallisce");
        close(fd);
        return 0;
}

/* sendmmsg/recvmmsg: Firefox QUIC reads UDP via recvmmsg. Without the hook
 * it receives raw SOCKS5 datagrams (with header) and discards them. */
static int phase_mmsg(const char *host, const char *port) {
        printf("--- phase 6: sendmmsg/recvmmsg ---\n");
        struct addrinfo *res = resolve_udp(host, port);
        int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (fd < 0) { perror("socket"); return -1; }
        set_timeout(fd);

        if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
                perror("connect for mmsg phase");
                close(fd); freeaddrinfo(res); return -1;
        }

        const char *p1 = "MMSG-ONE-";
        const char *p2 = "MMSG-TWO";
        char rbuf[2][64];
        struct iovec siov[2] = {
                { .iov_base = (void *)p1, .iov_len = strlen(p1) },
                { .iov_base = (void *)p2, .iov_len = strlen(p2) },
        };
        struct mmsghdr smsg[2];
        memset(smsg, 0, sizeof(smsg));
        smsg[0].msg_hdr.msg_iov = siov;
        smsg[0].msg_hdr.msg_iovlen = 1;
        smsg[1].msg_hdr.msg_iov = siov + 1;
        smsg[1].msg_hdr.msg_iovlen = 1;

        int ns = sendmmsg(fd, smsg, 2, 0);
        CHECK(ns == 2, "sendmmsg() invia 2 datagrammi");

        struct iovec riov[2] = {
                { .iov_base = rbuf[0], .iov_len = sizeof(rbuf[0]) },
                { .iov_base = rbuf[1], .iov_len = sizeof(rbuf[1]) },
        };
        struct mmsghdr rmsg[2];
        memset(rmsg, 0, sizeof(rmsg));
        rmsg[0].msg_hdr.msg_iov = riov;
        rmsg[0].msg_hdr.msg_iovlen = 1;
        rmsg[1].msg_hdr.msg_iov = riov + 1;
        rmsg[1].msg_hdr.msg_iovlen = 1;

        int nr = recvmmsg(fd, rmsg, 2, 0, NULL);
        CHECK(nr == 2, "recvmmsg() riceve 2 datagrammi");
        if (nr >= 1)
                CHECK(rmsg[0].msg_len == strlen(p1) &&
                      memcmp(rbuf[0], p1, strlen(p1)) == 0,
                      "recvmmsg()[0] payload corretto");
        if (nr >= 2)
                CHECK(rmsg[1].msg_len == strlen(p2) &&
                      memcmp(rbuf[1], p2, strlen(p2)) == 0,
                      "recvmmsg()[1] payload corretto");

        close(fd);
        freeaddrinfo(res);
        return 0;
}

/* Non-blocking socket: recv/recvfrom must return EAGAIN immediately,
 * not wait for the relay's internal timeout (10s). */
static int phase_nonblock(const char *host, const char *port) {
        printf("--- phase 7: non-blocking recv -> EAGAIN ---\n");
        struct addrinfo *res = resolve_udp(host, port);
        int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (fd < 0) { perror("socket"); return -1; }

        if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
                perror("connect for nonblock phase");
                close(fd); freeaddrinfo(res); return -1;
        }

        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);

        char buf[64];
        errno = 0;
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        CHECK(n == -1 && (errno == EAGAIN || errno == EWOULDBLOCK),
              "recv() on non-blocking socket -> EAGAIN");

        fcntl(fd, F_SETFL, flags);
        close(fd);
        freeaddrinfo(res);
        return 0;
}

int main(int argc, char **argv) {
        if (argc < 3) {
                fprintf(stderr, "Usage: %s <host> <port>\n", argv[0]);
                return 2;
        }
        phase_connected(argv[1], argv[2]);
        phase_unconnected(argv[1], argv[2]);
        phase_sendmsg(argv[1], argv[2]);
        phase_connected_v6(argv[1], argv[2]);
        phase_unspecified_v6();
        phase_mmsg(argv[1], argv[2]);
        phase_nonblock(argv[1], argv[2]);
        printf(failures ? "UDP TESTS FAILED (%d)\n" : "UDP TESTS PASSED\n", failures);
        return failures ? 1 : 0;
}
