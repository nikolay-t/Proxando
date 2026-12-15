/* Minimal SOCKS5 server for testing proxando's UDP relay locally.
 *
 * - TCP listener on 127.0.0.1:11080 accepts SOCKS5 CONNECT and UDP ASSOCIATE.
 * - CONNECT: completes the handshake, then echoes back everything it reads.
 * - UDP ASSOCIATE: replies with a BND.ADDR/PORT pointing at a local UDP socket
 *   that echoes every SOCKS5 UDP datagram back to its sender, preserving the
 *   request's ATYP/ADDR/PORT header (so ATYP=domain is exercised too).
 *
 * Every request target is logged to stderr as "SRV: ..." so run_tests.sh can
 * assert that domain names (proxy_dns fake-IP mapping) reach the proxy.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>

#define TCP_PORT 11080

static int udp_sock = -1;
static unsigned short udp_port = 0;

static int readn(int fd, void *buf, size_t len) {
        size_t off = 0;
        while (off < len) {
                ssize_t r = read(fd, (char *)buf + off, len - off);
                if (r <= 0) return -1;
                off += (size_t)r;
        }
        return 0;
}

static int writen(int fd, const void *buf, size_t len) {
        size_t off = 0;
        while (off < len) {
                ssize_t r = write(fd, (const char *)buf + off, len - off);
                if (r <= 0) return -1;
                off += (size_t)r;
        }
        return 0;
}

static void log_target(const char *what, const char *addr, unsigned short port_be) {
        fprintf(stderr, "SRV: %s target=%s port=%u\n", what, addr, ntohs(port_be));
        fflush(stderr);
}

static void *udp_echo_thread(void *arg) {
        (void)arg;
        unsigned char buf[65535];
        for (;;) {
                struct sockaddr_storage src;
                socklen_t src_len = sizeof(src);
                ssize_t n = recvfrom(udp_sock, buf, sizeof(buf), 0,
                                     (struct sockaddr *)&src, &src_len);
                if (n < 0) {
                        if (errno == EINTR) continue;
                        perror("SRV: udp recvfrom");
                        return NULL;
                }
                if (n < 4 || buf[2] != 0) continue; /* RSV(2) FRAG must be 0 */

                /* Request header: RSV(2) FRAG(1) ATYP(1) ADDR PORT DATA */
                size_t off = 3; /* ATYP position */
                unsigned char atyp = buf[off++];
                char addr[INET6_ADDRSTRLEN + 1] = {0};
                unsigned short port_be = 0;
                size_t addr_start;
                int is_domain = 0;

                if (atyp == 1) {
                        if (n - off < 6) continue;
                        inet_ntop(AF_INET, buf + off, addr, sizeof(addr));
                        addr_start = off; off += 4;
                } else if (atyp == 4) {
                        if (n - off < 18) continue;
                        inet_ntop(AF_INET6, buf + off, addr, sizeof(addr));
                        addr_start = off; off += 16;
                } else if (atyp == 3) {
                        if (n - off < 1) continue;
                        unsigned char dlen = buf[off++];
                        if ((size_t)(n - off) < dlen + 2) continue;
                        if (dlen > sizeof(addr) - 1) dlen = sizeof(addr) - 1;
                        memcpy(addr, buf + off, dlen);
                        addr[dlen] = 0;
                        is_domain = 1;
                        addr_start = off - 1; /* include len byte for echo */
                        off += dlen;
                } else {
                        continue;
                }
                memcpy(&port_be, buf + off, 2);
                off += 2;

                log_target("udp-assoc", addr, port_be);

                /* Echo: same header (ATYP+ADDR+PORT), same payload, back to sender */
                unsigned char *resp = malloc((size_t)n);
                if (!resp) continue;
                memcpy(resp, buf, off);           /* RSV+FRAG+ATYP+ADDR+PORT */
                memcpy(resp + off, buf + off, n - (ssize_t)off);
                (void)is_domain; (void)addr_start;
                sendto(udp_sock, resp, (size_t)n, 0,
                       (struct sockaddr *)&src, src_len);
                free(resp);
        }
        return NULL;
}

static void handle_client(int cfd) {
        unsigned char greet[2];
        if (readn(cfd, greet, 2) != 0 || greet[0] != 5) { close(cfd); return; }
        unsigned char methods[256];
        if (greet[1] > 0 && readn(cfd, methods, greet[1]) != 0) { close(cfd); return; }
        unsigned char reply[2] = {5, 0};
        if (writen(cfd, reply, 2) != 0) { close(cfd); return; }

        unsigned char req[4];
        if (readn(cfd, req, 4) != 0 || req[0] != 5) { close(cfd); return; }
        unsigned char cmd = req[1];
        /* ATYP is req[3]; read the address body */
        unsigned char atyp = req[3];
        char addr[INET6_ADDRSTRLEN + 1] = {0};
        unsigned short port_be = 0;
        size_t off = 0;
        unsigned char body[512];
        int need;
        if (atyp == 1) need = 4 + 2;
        else if (atyp == 4) need = 16 + 2;
        else if (atyp == 3) {
                unsigned char dlen;
                if (readn(cfd, &dlen, 1) != 0) { close(cfd); return; }
                if (readn(cfd, body, dlen + 2) != 0) { close(cfd); return; }
                if (dlen > sizeof(addr) - 1) dlen = sizeof(addr) - 1;
                memcpy(addr, body, dlen);
                addr[dlen] = 0;
                memcpy(&port_be, body + dlen, 2);
                off = dlen + 2;
                goto have_addr;
        } else { close(cfd); return; }
        if (readn(cfd, body, need) != 0) { close(cfd); return; }
        {
                char ip[INET6_ADDRSTRLEN];
                if (atyp == 1) inet_ntop(AF_INET, body, ip, sizeof(ip));
                else inet_ntop(AF_INET6, body, ip, sizeof(ip));
                snprintf(addr, sizeof(addr), "%s", ip);
                memcpy(&port_be, body + need - 2, 2);
        }
have_addr:
        (void)off;

        if (cmd == 1) { /* CONNECT */
                log_target("connect", addr, port_be);
                unsigned char ok[10] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
                if (writen(cfd, ok, sizeof(ok)) != 0) { close(cfd); return; }
                /* echo loop */
                char buf[8192];
                ssize_t n;
                while ((n = read(cfd, buf, sizeof(buf))) > 0)
                        if (writen(cfd, buf, (size_t)n) != 0) break;
        } else if (cmd == 3) { /* UDP ASSOCIATE */
                log_target("udp-associate", addr, port_be);
                unsigned char ok[10] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 0};
                ok[8] = (unsigned char)(udp_port >> 8);
                ok[9] = (unsigned char)(udp_port & 0xff);
                if (writen(cfd, ok, sizeof(ok)) != 0) { close(cfd); return; }
                /* Keep the control connection open until the client goes away. */
                char buf[256];
                while (read(cfd, buf, sizeof(buf)) > 0) {}
        }
        close(cfd);
}

int main(void) {
        udp_sock = socket(AF_INET, SOCK_DGRAM, 0);
        if (udp_sock < 0) { perror("udp socket"); return 1; }
        struct sockaddr_in u = {0};
        u.sin_family = AF_INET;
        u.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        u.sin_port = 0;
        if (bind(udp_sock, (struct sockaddr *)&u, sizeof(u)) != 0) {
                perror("udp bind"); return 1;
        }
        socklen_t ul = sizeof(u);
        getsockname(udp_sock, (struct sockaddr *)&u, &ul);
        udp_port = ntohs(u.sin_port);

        pthread_t th;
        if (pthread_create(&th, NULL, udp_echo_thread, NULL) != 0) {
                perror("pthread_create"); return 1;
        }
        pthread_detach(th);

        int lfd = socket(AF_INET, SOCK_STREAM, 0);
        if (lfd < 0) { perror("tcp socket"); return 1; }
        int one = 1;
        setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in a = {0};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = htons(TCP_PORT);
        if (bind(lfd, (struct sockaddr *)&a, sizeof(a)) != 0) {
                perror("tcp bind"); return 1;
        }
        if (listen(lfd, 16) != 0) { perror("listen"); return 1; }
        fprintf(stderr, "SRV: listening tcp=%d udp=%u\n", TCP_PORT, udp_port);
        fflush(stderr);

        for (;;) {
                int cfd = accept(lfd, NULL, NULL);
                if (cfd < 0) {
                        if (errno == EINTR) continue;
                        perror("accept"); return 1;
                }
                if (fork() == 0) {
                        close(lfd);
                        handle_client(cfd);
                        _exit(0);
                }
                close(cfd);
        }
}
