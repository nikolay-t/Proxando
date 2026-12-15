/* Mixed TCP+UDP test: verifies that enabling UDP relay does not hijack
 * normal TCP connections (the original --udp bug).
 *
 * Usage: test_mixed <host> <port>
 * Run under: proxando -f tests/proxychains_test.conf ./tests/test_mixed test.local 80
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netdb.h>

static int failures = 0;

static void set_timeout(int fd) {
        struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

static int tcp_echo(const char *host, const char *port) {
        printf("--- TCP phase: connect/send/recv ---\n");
        struct addrinfo hints = {0}, *res = NULL;
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, port, &hints, &res) != 0) {
                fprintf(stderr, "getaddrinfo(%s) failed\n", host);
                return -1;
        }
        int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
                perror("tcp connect");
                failures++;
                close(fd); freeaddrinfo(res);
                return -1;
        }
        set_timeout(fd);
        const char *payload = "PROXANDO-TCP-ECHO";
        if (send(fd, payload, strlen(payload), 0) != (ssize_t)strlen(payload)) {
                perror("tcp send"); failures++;
        }
        char buf[256] = {0};
        ssize_t n = recv(fd, buf, sizeof(buf) - 1, 0);
        if (n > 0 && memcmp(buf, payload, (size_t)n < strlen(payload) ? (size_t)n : strlen(payload)) == 0) {
                printf("PASS: TCP echo received\n");
        } else {
                printf("FAIL: TCP echo (n=%zd errno=%s)\n", n, strerror(errno));
                failures++;
        }
        close(fd);
        freeaddrinfo(res);
        return 0;
}

static int udp_echo(const char *host, const char *port) {
        printf("--- UDP phase: connect/send/recv ---\n");
        struct addrinfo hints = {0}, *res = NULL;
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_DGRAM;
        if (getaddrinfo(host, port, &hints, &res) != 0) {
                fprintf(stderr, "getaddrinfo(%s) failed\n", host);
                return -1;
        }
        int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        if (fd < 0) { perror("udp socket"); failures++; return -1; }
        set_timeout(fd);
        if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
                perror("udp connect"); failures++;
                close(fd); freeaddrinfo(res); return -1;
        }
        const char *payload = "PROXANDO-UDP-ECHO";
        if (send(fd, payload, strlen(payload), 0) != (ssize_t)strlen(payload)) {
                perror("udp send"); failures++;
        }
        char buf[256] = {0};
        ssize_t n = recv(fd, buf, sizeof(buf) - 1, 0);
        if (n > 0 && memcmp(buf, payload, strlen(payload)) == 0) {
                printf("PASS: UDP echo received\n");
        } else {
                printf("FAIL: UDP echo (n=%zd errno=%s)\n", n, strerror(errno));
                failures++;
        }
        close(fd);
        freeaddrinfo(res);
        return 0;
}

int main(int argc, char **argv) {
        if (argc < 3) {
                fprintf(stderr, "Usage: %s <host> <port>\n", argv[0]);
                return 2;
        }
        tcp_echo(argv[1], argv[2]);
        udp_echo(argv[1], argv[2]);
        printf(failures ? "MIXED TESTS FAILED (%d)\n" : "MIXED TESTS PASSED\n", failures);
        return failures ? 1 : 0;
}
