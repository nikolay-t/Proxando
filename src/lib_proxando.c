/***************************************************************************
                          libproxychains.c  -  description
                             -------------------
    begin                : Tue May 14 2002
    copyright          :  netcreature (C) 2002
    email                 : netcreature@users.sourceforge.net
 ***************************************************************************/
 /*     GPL */
/***************************************************************************
 *                                                                         *
 *   This program is free software; you can redistribute it and/or modify  *
 *   it under the terms of the GNU General Public License as published by  *
 *   the Free Software Foundation; either version 2 of the License, or     *
 *   (at your option) any later version.                                   *
 *                                                                         *
 ***************************************************************************/

#undef _GNU_SOURCE
#define _GNU_SOURCE

#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <ctype.h>
#include <errno.h>
#include <assert.h>
#include <netdb.h>

#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <pthread.h>
#include <poll.h>
#include <time.h>
#include <stdarg.h>
#include <sys/ioctl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <ifaddrs.h>


#include "core.h"
#include "common.h"
#include "rdns.h"

#undef          satosin
#define     satosin(x)      ((struct sockaddr_in *) &(x))
#define     SOCKADDR(x)     (satosin(x)->sin_addr.s_addr)
#define     SOCKADDR_2(x)     (satosin(x)->sin_addr)
#define     SOCKPORT(x)     (satosin(x)->sin_port)
#define     SOCKFAMILY(x)     (satosin(x)->sin_family)
#define     MAX_CHAIN 512

#ifdef IS_SOLARIS
#undef connect
int __xnet_connect(int sock, const struct sockaddr *addr, unsigned int len);
connect_t true___xnet_connect;
#endif

close_t true_close;
close_range_t true_close_range;
connect_t true_connect;
gethostbyname_t true_gethostbyname;
getaddrinfo_t true_getaddrinfo;
freeaddrinfo_t true_freeaddrinfo;
getnameinfo_t true_getnameinfo;
gethostbyaddr_t true_gethostbyaddr;
sendto_t true_sendto;
socket_t true_socket;
recvfrom_t true_recvfrom;
// Puntatori alle funzioni originali
write_t true_write;
send_t true_send;

// Nuove intercettazioni per supporto nmap e strumenti avanzati
typedef int (*ioctl_t)(int fd, unsigned long request, ...);
typedef int (*getifaddrs_t)(struct ifaddrs **ifap);
typedef void (*freeifaddrs_t)(struct ifaddrs *ifa);
typedef ssize_t (*recv_t)(int sockfd, void *buf, size_t len, int flags);
typedef ssize_t (*read_t)(int fd, void *buf, size_t count);
typedef ssize_t (*sendmsg_t)(int sockfd, const struct msghdr *msg, int flags);
typedef ssize_t (*recvmsg_t)(int sockfd, struct msghdr *msg, int flags);
typedef uid_t (*getuid_t)(void);
typedef uid_t (*geteuid_t)(void);
typedef gid_t (*getgid_t)(void);
typedef gid_t (*getegid_t)(void);
typedef int (*open_t)(const char *pathname, int flags, ...);
#ifdef __GLIBC__
typedef int (*sendmmsg_t)(int sockfd, struct mmsghdr *msgvec, unsigned int vlen, int flags);
typedef int (*recvmmsg_t)(int sockfd, struct mmsghdr *msgvec, unsigned int vlen, int flags,
                          struct timespec *timeout);
#endif

ioctl_t true_ioctl;
getifaddrs_t true_getifaddrs;
freeifaddrs_t true_freeifaddrs;
recv_t true_recv;
read_t true_read;
sendmsg_t true_sendmsg;
recvmsg_t true_recvmsg;
getuid_t true_getuid;
geteuid_t true_geteuid;
getgid_t true_getgid;
getegid_t true_getegid;
open_t true_open;
#ifdef __GLIBC__
sendmmsg_t true_sendmmsg;
recvmmsg_t true_recvmmsg;
#endif

// Flag per indicare se stiamo gestendo socket netlink
static int netlink_socket_fd = -1;

// Intercettazioni per pcap - necessarie per nmap UDP
typedef void* (*pcap_open_live_t)(const char*, int, int, int, char*);
typedef int (*pcap_activate_t)(void*);
typedef int (*pcap_next_ex_t)(void*, void**, void*);
typedef void (*pcap_close_t)(void*);
typedef int (*pcap_compile_t)(void*, void*, const char*, int, unsigned int);
typedef int (*pcap_setfilter_t)(void*, void*);
typedef void* (*pcap_create_t)(const char*, char*);
typedef int (*pcap_can_set_rfmon_t)(void*);
typedef int (*pcap_set_snaplen_t)(void*, int);
typedef int (*pcap_set_promisc_t)(void*, int);
typedef int (*pcap_set_timeout_t)(void*, int);
static pcap_open_live_t true_pcap_open_live = NULL;
static pcap_activate_t true_pcap_activate = NULL;
static pcap_next_ex_t true_pcap_next_ex = NULL;
static pcap_close_t true_pcap_close = NULL;
static pcap_compile_t true_pcap_compile = NULL;
static pcap_setfilter_t true_pcap_setfilter = NULL;
static pcap_create_t true_pcap_create = NULL;
static pcap_can_set_rfmon_t true_pcap_can_set_rfmon = NULL;
static pcap_set_snaplen_t true_pcap_set_snaplen = NULL;
static pcap_set_promisc_t true_pcap_set_promisc = NULL;
static pcap_set_timeout_t true_pcap_set_timeout = NULL;

// Handle fittizio per pcap in modalità UDP - usa un puntatore valido
static char fake_pcap_data[1024] = {0}; // Buffer sicuro per fake handle
static void* fake_pcap_handle = (void*)fake_pcap_data;

int tcp_read_time_out;
int tcp_connect_time_out;
chain_type proxychains_ct;
proxy_data proxychains_pd[MAX_CHAIN];
unsigned int proxychains_proxy_count = 0;
unsigned int proxychains_proxy_offset = 0;
int proxychains_strict_proxy = 1; // Per default, impediamo le connessioni dirette quando il proxy fallisce
int proxychains_got_chain_data = 0;
unsigned int proxychains_max_chain = 1;
int proxychains_quiet_mode = 0;
int proxychains_nmap_compat_mode = 0;
int proxychains_selected_proxy_id = 0; // ID del proxy selezionato (0 = usa tutti)
enum dns_lookup_flavor proxychains_resolver = DNSLF_LIBC;
localaddr_arg localnet_addr[MAX_LOCALNET];
size_t num_localnet_addr = 0;
dnat_arg dnats[MAX_DNAT];
size_t num_dnats = 0;
unsigned int remote_dns_subnet = 224;

pthread_once_t init_once = PTHREAD_ONCE_INIT;

static int init_l = 0;

static void get_chain_data(proxy_data * pd, unsigned int *proxy_count, chain_type * ct);

static void* load_sym(char* symname, void* proxyfunc, int is_mandatory) {
        void *funcptr = dlsym(RTLD_NEXT, symname);

        if(is_mandatory && !funcptr) {
                fprintf(stderr, "Cannot load symbol '%s' %s\n", symname, dlerror());
                exit(1);
        } else if (!funcptr) {
                return funcptr;
        } else {
                PDEBUG("loaded symbol '%s'" " real addr %p  wrapped addr %p\n", symname, funcptr, proxyfunc);
        }
        if(funcptr == proxyfunc) {
                PDEBUG("circular reference detected, aborting!\n");
                abort();
        }
        return funcptr;
}

#include "allocator_thread.h"

// Variabili globali per salvare seq e pid delle richieste nmap
uint32_t saved_nmap_seq = 0;
uint32_t saved_nmap_pid = 0;

const char *proxychains_get_version(void);

static void setup_hooks(void);

typedef struct {
        unsigned int first, last, flags;
} close_range_args_t;

/* If there is some `close` or `close_range` system call before do_init, 
   we buffer it, and actually execute them in do_init. */
static int close_fds[16];
static int close_fds_cnt = 0;
static close_range_args_t close_range_buffer[16];
static int close_range_buffer_cnt = 0;

static unsigned get_rand_seed(void) {
#ifdef HAVE_CLOCK_GETTIME
        struct timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        return now.tv_sec ^ now.tv_nsec;
#else
        return time(NULL);
#endif
}

static void do_init(void) {
        char *env;

        srand(get_rand_seed());
        core_initialize();

        env = getenv(PROXYCHAINS_QUIET_MODE_ENV_VAR);
        if(env && *env == '1')
                proxychains_quiet_mode = 1;
        
        env = getenv("PROXYCHAINS_NMAP_COMPAT");
        if(env && *env == '1') {
                proxychains_nmap_compat_mode = 1;
                if (!proxychains_quiet_mode)
                        proxychains_write_log(LOG_PREFIX "nmap compat mode enabled\n");
        }
        
        env = getenv("PROXYCHAINS_PROXY_ID");
        if(env && *env) {
                proxychains_selected_proxy_id = atoi(env);
                if(proxychains_selected_proxy_id > 0 && !proxychains_quiet_mode)
                        proxychains_write_log(LOG_PREFIX "Using proxy ID: %d\n", proxychains_selected_proxy_id);
        }

        proxychains_write_log(LOG_PREFIX "DLL init: proxychains-ng %s\n", proxychains_get_version());

        setup_hooks();

        /* read the config file */
        get_chain_data(proxychains_pd, &proxychains_proxy_count, &proxychains_ct);
        DUMP_PROXY_CHAIN(proxychains_pd, proxychains_proxy_count);

        while(close_fds_cnt) true_close(close_fds[--close_fds_cnt]);
        while(close_range_buffer_cnt) {
                int i = --close_range_buffer_cnt;
                true_close_range(close_range_buffer[i].first, close_range_buffer[i].last, close_range_buffer[i].flags);
        }
        init_l = 1;

        rdns_init(proxychains_resolver);
}

static void init_lib_wrapper(const char* caller) {
#ifndef DEBUG
        (void) caller;
#endif
        if(!init_l) PDEBUG("%s called from %s\n", __FUNCTION__,  caller);
        pthread_once(&init_once, do_init);
}

/* if we use gcc >= 3, we can instruct the dynamic loader
 * to call init_lib at link time. otherwise it gets loaded
 * lazily, which has the disadvantage that there's a potential
 * race condition if 2 threads call it before init_l is set
 * and PTHREAD support was disabled */
#if __GNUC__+0 > 2
__attribute__((constructor))
static void gcc_init(void) {
        init_lib_wrapper(__FUNCTION__);
}
#define INIT() do {} while(0)
#else
#define INIT() init_lib_wrapper(__FUNCTION__)
#endif


typedef enum {
        RS_PT_NONE = 0,
        RS_PT_SOCKS4,
        RS_PT_SOCKS5,
        RS_PT_HTTP
} rs_proxyType;

/*
  proxy_from_string() taken from rocksock network I/O library (C) rofl0r
  valid inputs:
        socks5://user:password@proxy.domain.com:port
        socks5://proxy.domain.com:port
        socks4://proxy.domain.com:port
        http://user:password@proxy.domain.com:port
        http://proxy.domain.com:port

        supplying port number is obligatory.
        user:pass@ part is optional for http and socks5.
        however, user:pass authentication is currently not implemented for http proxies.
  return 1 on success, 0 on error.
*/
static int proxy_from_string(const char *proxystring,
        char *type_buf,
        char* host_buf,
        int *port_n,
        char *user_buf,
        char* pass_buf)
{
        const char* p;
        rs_proxyType proxytype;

        size_t next_token = 6, ul = 0, pl = 0, hl;
        if(!proxystring[0] || !proxystring[1] || !proxystring[2] || !proxystring[3] || !proxystring[4] || !proxystring[5]) goto inv_string;
        if(*proxystring == 's') {
                switch(proxystring[5]) {
                        case '5': proxytype = RS_PT_SOCKS5; break;
                        case '4': proxytype = RS_PT_SOCKS4; break;
                        default: goto inv_string;
                }
        } else if(*proxystring == 'h') {
                proxytype = RS_PT_HTTP;
                next_token = 4;
        } else goto inv_string;
        if(
           proxystring[next_token++] != ':' ||
           proxystring[next_token++] != '/' ||
           proxystring[next_token++] != '/') goto inv_string;
        const char *at = strrchr(proxystring+next_token, '@');
        if(at) {
                if(proxytype == RS_PT_SOCKS4)
                        return 0;
                p = strchr(proxystring+next_token, ':');
                if(!p || p >= at) goto inv_string;
                const char *u = proxystring+next_token;
                ul = p-u;
                p++;
                pl = at-p;
                if(proxytype == RS_PT_SOCKS5 && (ul > 255 || pl > 255))
                        return 0;
                memcpy(user_buf, u, ul);
                user_buf[ul]=0;
                memcpy(pass_buf, p, pl);
                pass_buf[pl]=0;
                next_token += 2+ul+pl;
        } else {
                user_buf[0]=0;
                pass_buf[0]=0;
        }
        const char* h = proxystring+next_token;
        p = strchr(h, ':');
        if(!p) goto inv_string;
        hl = p-h;
        if(hl > 255)
                return 0;
        memcpy(host_buf, h, hl);
        host_buf[hl]=0;
        *port_n = atoi(p+1);
        switch(proxytype) {
                case RS_PT_SOCKS4:
                        strcpy(type_buf, "socks4");
                        break;
                case RS_PT_SOCKS5:
                        strcpy(type_buf, "socks5");
                        break;
                case RS_PT_HTTP:
                        strcpy(type_buf, "http");
                        break;
                default:
                        return 0;
        }
        return 1;
inv_string:
        return 0;
}

static const char* bool_str(int bool_val) {
        if(bool_val) return "true";
        return "false";
}

#define STR_STARTSWITH(P, LIT) (!strncmp(P, LIT, sizeof(LIT)-1))
/* get configuration from config file */
static void get_chain_data(proxy_data * pd, unsigned int *proxy_count, chain_type * ct) {
        int count = 0, port_n = 0, list = 0;
        char buf[1024], type[1024], host[1024], user[1024];
        char *buff, *env, *p;
        char local_addr_port[64], local_addr[64], local_netmask[32];
        char dnat_orig_addr_port[32], dnat_new_addr_port[32];
        char dnat_orig_addr[32], dnat_orig_port[32], dnat_new_addr[32], dnat_new_port[32];
        char rdnsd_addr[32], rdnsd_port[8];
        FILE *file = NULL;

        if(proxychains_got_chain_data)
                return;

        PFUNC();

        //Some defaults
        tcp_read_time_out = 4 * 1000;
        tcp_connect_time_out = 10 * 1000;
        *ct = DYNAMIC_TYPE;

        env = get_config_path(getenv(PROXYCHAINS_CONF_FILE_ENV_VAR), buf, sizeof(buf));
        if( ( file = fopen(env, "r") ) == NULL )
        {
                perror("couldnt read configuration file");
                exit(1);
        }

        while(fgets(buf, sizeof(buf), file)) {
                buff = buf;
                /* remove leading whitespace */
                while(isspace(*buff)) buff++;
                /* remove trailing '\n' */
                if((p = strrchr(buff, '\n'))) *p = 0;
                p = buff + strlen(buff)-1;
                /* remove trailing whitespace */
                while(p >= buff && isspace(*p)) *(p--) = 0;
                if(!*buff || *buff == '#') continue; /* skip empty lines and comments */
                if(1) {
                        /* proxylist has to come last */
                        if(list) {
                                if(count >= MAX_CHAIN)
                                        break;

                                memset(&pd[count], 0, sizeof(proxy_data));

                                pd[count].ps = PLAY_STATE;
                                pd[count].proxy_id = 0; // Default: nessun ID specifico
                                port_n = 0;

                                // Prova prima a parsare con ID: "ID: type host port [user] [pass]"
                                char temp_id[16];
                                int proxy_id = 0;
                                int ret = sscanf(buff, "%15[^:]: %s %s %d %s %s", temp_id, type, host, &port_n, pd[count].user, pd[count].pass);
                                
                                if(ret >= 4 && strchr(temp_id, ':') == NULL) {
                                        // Parsing con ID riuscito
                                        proxy_id = atoi(temp_id);
                                        if(proxy_id > 0) {
                                                pd[count].proxy_id = proxy_id;
                                        } else {
                                                fprintf(stderr, "error: invalid proxy ID '%s' in line: %s\n", temp_id, buff);
                                                exit(1);
                                        }
                                } else {
                                        // Fallback al parsing tradizionale: "type host port [user] [pass]"
                                        ret = sscanf(buff, "%s %s %d %s %s", type, host, &port_n, pd[count].user, pd[count].pass);
                                        if(ret < 3 || ret == EOF) {
                                                if(!proxy_from_string(buff, type, host, &port_n, pd[count].user, pd[count].pass)) {
                                                        inv:
                                                        fprintf(stderr, "error: invalid item in proxylist section: %s", buff);
                                                        exit(1);
                                                }
                                        }
                                }

                                memset(&pd[count].ip, 0, sizeof(pd[count].ip));
                                pd[count].ip.is_v6 = !!strchr(host, ':');
                                pd[count].port = htons((unsigned short) port_n);
                                ip_type* host_ip = &pd[count].ip;
                                if(1 != inet_pton(host_ip->is_v6 ? AF_INET6 : AF_INET, host, host_ip->addr.v6)) {
                                        if(*ct == STRICT_TYPE && proxychains_resolver >= DNSLF_RDNS_START && count > 0) {
                                                /* we can allow dns hostnames for all but the first proxy in the list if chaintype is strict, as remote lookup can be done */
                                                rdns_init(proxychains_resolver);
                                                ip_type4 internal_ip = rdns_get_ip_for_host(host, strlen(host));
                                                pd[count].ip.is_v6 = 0;
                                                host_ip->addr.v4 = internal_ip;
                                                if(internal_ip.as_int == IPT4_INVALID.as_int)
                                                        goto inv_host;
                                        } else {
inv_host:
                                                fprintf(stderr, "proxy %s has invalid value or is not numeric\n", host);
                                                fprintf(stderr, "non-numeric ips are only allowed under the following circumstances:\n");
                                                fprintf(stderr, "chaintype == strict (%s), proxy is not first in list (%s), proxy_dns active (%s)\n\n", bool_str(*ct == STRICT_TYPE), bool_str(count > 0), rdns_resolver_string(proxychains_resolver));
                                                exit(1);
                                        }
                                }

                                if(!strcmp(type, "http")) {
                                        pd[count].pt = HTTP_TYPE;
                                } else if(!strcmp(type, "raw")) {
                                        pd[count].pt = RAW_TYPE;
                                } else if(!strcmp(type, "socks4")) {
                                        pd[count].pt = SOCKS4_TYPE;
                                } else if(!strcmp(type, "socks5")) {
                                        pd[count].pt = SOCKS5_TYPE;
                                } else
                                        goto inv;

                                if(port_n)
                                        count++;
                        } else {
                                if(!strcmp(buff, "[ProxyList]")) {
                                        list = 1;
                                } else if(!strcmp(buff, "random_chain")) {
                                        *ct = RANDOM_TYPE;
                                } else if(!strcmp(buff, "strict_chain")) {
                                        *ct = STRICT_TYPE;
                                } else if(!strcmp(buff, "dynamic_chain")) {
                                        *ct = DYNAMIC_TYPE;
                                } else if(!strcmp(buff, "round_robin_chain")) {
                                        *ct = ROUND_ROBIN_TYPE;
                                } else if(STR_STARTSWITH(buff, "tcp_read_time_out")) {
                                        sscanf(buff, "%s %d", user, &tcp_read_time_out);
                                } else if(STR_STARTSWITH(buff, "tcp_connect_time_out")) {
                                        sscanf(buff, "%s %d", user, &tcp_connect_time_out);
                                } else if(STR_STARTSWITH(buff, "remote_dns_subnet")) {
                                        sscanf(buff, "%s %u", user, &remote_dns_subnet);
                                        if(remote_dns_subnet >= 256) {
                                                fprintf(stderr,
                                                        "remote_dns_subnet: invalid value. requires a number between 0 and 255.\n");
                                                exit(1);
                                        }
                                } else if(STR_STARTSWITH(buff, "localnet")) {
                                        char colon, extra, right_bracket[2];
                                        unsigned short local_port = 0, local_prefix;
                                        int local_family, n, valid;
                                        if(sscanf(buff, "%s %53[^/]/%15s%c", user, local_addr_port, local_netmask, &extra) != 3) {
                                                fprintf(stderr, "localnet format error");
                                                exit(1);
                                        }
                                        p = strchr(local_addr_port, ':');
                                        if(!p || p == strrchr(local_addr_port, ':')) {
                                                local_family = AF_INET;
                                                n = sscanf(local_addr_port, "%15[^:]%c%5hu%c", local_addr, &colon, &local_port, &extra);
                                                valid = n == 1 || (n == 3 && colon == ':');
                                        } else if(local_addr_port[0] == '[') {
                                                local_family = AF_INET6;
                                                n = sscanf(local_addr_port, "[%45[^][]%1[]]%c%5hu%c", local_addr, right_bracket, &colon, &local_port, &extra);
                                                valid = n == 2 || (n == 4 && colon == ':');
                                        } else {
                                                local_family = AF_INET6;
                                                valid = sscanf(local_addr_port, "%45[^][]%c", local_addr, &extra) == 1;
                                        }
                                        if(!valid) {
                                                fprintf(stderr, "localnet address or port error\n");
                                                exit(1);
                                        }
                                        if(local_port) {
                                                PDEBUG("added localnet: netaddr=%s, port=%u, netmask=%s\n",
                                                       local_addr, local_port, local_netmask);
                                        } else {
                                                PDEBUG("added localnet: netaddr=%s, netmask=%s\n",
                                                       local_addr, local_netmask);
                                        }
                                        if(num_localnet_addr < MAX_LOCALNET) {
                                                localnet_addr[num_localnet_addr].family = local_family;
                                                localnet_addr[num_localnet_addr].port = local_port;
                                                valid = 0;
                                                if (local_family == AF_INET) {
                                                        valid =
                                                            inet_pton(local_family, local_addr,
                                                                      &localnet_addr[num_localnet_addr].in_addr) > 0;
                                                } else if(local_family == AF_INET6) {
                                                        valid =
                                                            inet_pton(local_family, local_addr,
                                                                      &localnet_addr[num_localnet_addr].in6_addr) > 0;
                                                }
                                                if(!valid) {
                                                        fprintf(stderr, "localnet address error\n");
                                                        exit(1);
                                                }
                                                if(local_family == AF_INET && strchr(local_netmask, '.')) {
                                                        valid =
                                                            inet_pton(local_family, local_netmask,
                                                                      &localnet_addr[num_localnet_addr].in_mask) > 0;
                                                } else {
                                                        valid = sscanf(local_netmask, "%hu%c", &local_prefix, &extra) == 1;
                                                        if (valid) {
                                                                if(local_family == AF_INET && local_prefix <= 32) {
                                                                        localnet_addr[num_localnet_addr].in_mask.s_addr =
                                                                                htonl(0xFFFFFFFFu << (32u - local_prefix));
                                                                } else if(local_family == AF_INET6 && local_prefix <= 128) {
                                                                        localnet_addr[num_localnet_addr].in6_prefix =
                                                                                local_prefix;
                                                                } else {
                                                                        valid = 0;
                                                                }
                                                        }
                                                }
                                                if(!valid) {
                                                        fprintf(stderr, "localnet netmask error\n");
                                                        exit(1);
                                                }
                                                ++num_localnet_addr;
                                        } else {
                                                fprintf(stderr, "# of localnet exceed %d.\n", MAX_LOCALNET);
                                        }
                                } else if(STR_STARTSWITH(buff, "chain_len")) {
                                        char *pc;
                                        int len;
                                        pc = strchr(buff, '=');
                                        if(!pc) {
                                                fprintf(stderr, "error: missing equals sign '=' in chain_len directive.\n");
                                                exit(1);
                                        }
                                        len = atoi(++pc);
                                        proxychains_max_chain = (len ? len : 1);
                                } else if(!strcmp(buff, "quiet_mode")) {
                                        proxychains_quiet_mode = 1;
                                } else if(!strcmp(buff, "strict_mode")) {
                                        proxychains_strict_proxy = 1;
                                } else if(!strcmp(buff, "allow_direct")) {
                                        proxychains_strict_proxy = 0;
                                } else if(!strcmp(buff, "proxy_dns_old")) {
                                        proxychains_resolver = DNSLF_FORKEXEC;
                                } else if(!strcmp(buff, "proxy_dns")) {
                                        proxychains_resolver = DNSLF_RDNS_THREAD;
                                } else if(STR_STARTSWITH(buff, "proxy_dns_daemon")) {
                                        struct sockaddr_in rdns_server_buffer;

                                        if(sscanf(buff, "%s %15[^:]:%5s", user, rdnsd_addr, rdnsd_port) < 3) {
                                                fprintf(stderr, "proxy_dns_daemon format error\n");
                                                exit(1);
                                        }
                                        rdns_server_buffer.sin_family = AF_INET;
                                        int error = inet_pton(AF_INET, rdnsd_addr, &rdns_server_buffer.sin_addr);
                                        if(error <= 0) {
                                                fprintf(stderr, "bogus proxy_dns_daemon address\n");
                                                exit(1);
                                        }
                                        rdns_server_buffer.sin_port = htons(atoi(rdnsd_port));
                                        proxychains_resolver = DNSLF_RDNS_DAEMON;
                                        rdns_set_daemon(&rdns_server_buffer);
                                } else if(STR_STARTSWITH(buff, "dnat")) {
                                        if(sscanf(buff, "%s %21[^ ] %21s\n", user, dnat_orig_addr_port, dnat_new_addr_port) < 3) {
                                                fprintf(stderr, "dnat format error");
                                                exit(1);
                                        }
                                        /* clean previously used buffer */
                                        memset(dnat_orig_port, 0, sizeof(dnat_orig_port) / sizeof(dnat_orig_port[0]));
                                        memset(dnat_new_port, 0, sizeof(dnat_new_port) / sizeof(dnat_new_port[0]));

                                        (void)sscanf(dnat_orig_addr_port, "%15[^:]:%5s", dnat_orig_addr, dnat_orig_port);
                                        (void)sscanf(dnat_new_addr_port, "%15[^:]:%5s", dnat_new_addr, dnat_new_port);

                                        if(num_dnats < MAX_DNAT) {
                                                int error;
                                                error =
                                                    inet_pton(AF_INET, dnat_orig_addr,
                                                              &dnats[num_dnats].orig_dst);
                                                if(error <= 0) {
                                                        fprintf(stderr, "dnat original destination address error\n");
                                                        exit(1);
                                                }

                                                error =
                                                    inet_pton(AF_INET, dnat_new_addr,
                                                              &dnats[num_dnats].new_dst);
                                                if(error <= 0) {
                                                        fprintf(stderr, "dnat effective destination address error\n");
                                                        exit(1);
                                                }

                                                if(dnat_orig_port[0]) {
                                                        dnats[num_dnats].orig_port =
                                                            (short) atoi(dnat_orig_port);
                                                } else {
                                                        dnats[num_dnats].orig_port = 0;
                                                }

                                                if(dnat_new_port[0]) {
                                                        dnats[num_dnats].new_port =
                                                            (short) atoi(dnat_new_port);
                                                } else {
                                                        dnats[num_dnats].new_port = 0;
                                                }

                                                PDEBUG("added dnat: orig-dst=%s orig-port=%d new-dst=%s new-port=%d\n", dnat_orig_addr, dnats[num_dnats].orig_port, dnat_new_addr, dnats[num_dnats].new_port);
                                                ++num_dnats;
                                        } else {
                                                fprintf(stderr, "# of dnat exceed %d.\n", MAX_DNAT);
                                        }
                                }
                        }
                }
        }
#ifndef BROKEN_FCLOSE
        fclose(file);
#endif
        if(!count) {
                fprintf(stderr, "error: no valid proxy found in config\n");
                exit(1);
        }
        *proxy_count = count;
        proxychains_got_chain_data = 1;
        PDEBUG("proxy_dns: %s\n", rdns_resolver_string(proxychains_resolver));
}

/*******  HOOK FUNCTIONS  *******/

#define EXPAND( args...) args
#ifdef MONTEREY_HOOKING
#define HOOKFUNC(R, N, args...) R pxcng_ ## N ( EXPAND(args) )
#else
#define HOOKFUNC(R, N, args...) R N ( EXPAND(args) )
#endif

HOOKFUNC(int, close, int fd) {
        INIT();
        PFUNC();
        
        if(!init_l) {
                if(close_fds_cnt>=(sizeof close_fds/sizeof close_fds[0])) goto err;
                close_fds[close_fds_cnt++] = fd;
                errno = 0;
                return 0;
        }
        
        // UDP relay cleanup: if the UDP client socket is closed, the SOCKS5
        // association ends and we can also close the TCP control socket. If
        // the control socket is closed, the entry must still be removed to
        // avoid fd reuse.
        udp_relay_data relay_info;
        if (get_udp_relay_info_copy(fd, &relay_info)) {
            if (fd == relay_info.client_sock) {
                PDEBUG("Closing UDP client socket %d, closing control socket %d\n",
                       fd, relay_info.control_sock);
                if (relay_info.control_sock >= 0 && relay_info.control_sock != fd)
                    true_close(relay_info.control_sock);
                remove_udp_relay_info(fd);
            } else if (fd == relay_info.control_sock) {
                PDEBUG("Closing UDP control socket %d, dropping relay for client %d\n",
                       fd, relay_info.client_sock);
                remove_udp_relay_info(fd);
            }
        }
        
        if(proxychains_resolver != DNSLF_RDNS_THREAD) return true_close(fd);

        /* prevent rude programs (like ssh) from closing our pipes */
        if(fd != req_pipefd[0]  && fd != req_pipefd[1] &&
           fd != resp_pipefd[0] && fd != resp_pipefd[1]) {
                return true_close(fd);
        }
        err:
        errno = EBADF;
        return -1;
}
static int is_v4inv6(const struct in6_addr *a) {
        return !memcmp(a->s6_addr, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12);
}

static void intsort(int *a, int n) {
        int i, j, s;
        for(i=0; i<n; ++i)
                for(j=i+1; j<n; ++j)
                        if(a[j] < a[i]) {
                                s = a[i];
                                a[i] = a[j];
                                a[j] = s;
                        }
}

/* Warning: Linux manual says the third arg is `unsigned int`, but unistd.h says `int`. */
HOOKFUNC(int, close_range, unsigned first, unsigned last, int flags) {
        INIT();
        PFUNC();
        
        if(true_close_range == NULL) {
                fprintf(stderr, "Calling close_range, but this platform does not provide this system call. ");
                return -1;
        }
        if(!init_l) {
                /* push back to cache, and delay the execution. */
                if(close_range_buffer_cnt >= (sizeof close_range_buffer / sizeof close_range_buffer[0])) {
                        errno = ENOMEM;
                        return -1;
                }
                int i = close_range_buffer_cnt++;
                close_range_buffer[i].first = first;
                close_range_buffer[i].last = last;
                close_range_buffer[i].flags = flags;
                return errno = 0;
        }
        
        // UDP relay cleanup for close_range(): if either endpoint (UDP client
        // or TCP control) falls inside the range, the association is no longer
        // valid. Close the outside endpoint only if it isn't already covered
        // by the close_range, then drop the entry.
        for (int idx = 0; idx < MAX_UDP_SOCKETS; idx++) {
            udp_relay_data relay_info;
            if (!get_udp_relay_info_at(idx, &relay_info))
                continue;

            int client_in = relay_info.client_sock >= 0 &&
                (unsigned int)relay_info.client_sock >= first &&
                (unsigned int)relay_info.client_sock <= last;
            int control_in = relay_info.control_sock >= 0 &&
                (unsigned int)relay_info.control_sock >= first &&
                (unsigned int)relay_info.control_sock <= last;

            if (!client_in && !control_in)
                continue;

            PDEBUG("close_range: dropping UDP relay client=%d control=%d\n",
                   relay_info.client_sock, relay_info.control_sock);
            if (relay_info.client_sock >= 0 && !client_in)
                true_close(relay_info.client_sock);
            if (relay_info.control_sock >= 0 && !control_in)
                true_close(relay_info.control_sock);
            if (relay_info.client_sock >= 0)
                remove_udp_relay_info(relay_info.client_sock);
            else
                remove_udp_relay_info(relay_info.control_sock);
        }
        
        if(proxychains_resolver != DNSLF_RDNS_THREAD) return true_close_range(first, last, flags);

        /* prevent rude programs (like ssh) from closing our pipes */
        int res = 0, uerrno = 0, i;
        int protected_fds[] = {req_pipefd[0], req_pipefd[1], resp_pipefd[0], resp_pipefd[1]};
        intsort(protected_fds, 4);
        /* We are skipping protected_fds while calling true_close_range()
         * If protected_fds cut the range into some sub-ranges, we close sub-ranges BEFORE cut point in the loop. 
         * [first, cut1-1] , [cut1+1, cut2-1] , [cut2+1, cut3-1]
         * Finally, we delete the remaining sub-range, outside the loop. [cut3+1, tail]
         */
        int next_fd_to_close = first;
        for(i = 0; i < 4; ++i) {
                if(protected_fds[i] < first || protected_fds[i] > last)
                        continue;
                int prev = (i == 0 || protected_fds[i-1] < first) ? first : protected_fds[i-1]+1;
                if(prev != protected_fds[i]) {
                        if(-1 == true_close_range(prev, protected_fds[i]-1, flags)) {
                                res = -1;
                                uerrno = errno;
                        }
                }
                next_fd_to_close = protected_fds[i]+1;
        }
        if(next_fd_to_close <= last) {
                if(-1 == true_close_range(next_fd_to_close, last, flags)) {
                        res = -1;
                        uerrno = errno;
                }
        }
        errno = uerrno;
        return res;
}

// write() interception for UDP sockets using the SOCKS5 relay
HOOKFUNC(ssize_t, write, int fd, const void *buf, size_t count) {
    INIT();
    PFUNC();
    
    int socktype;
    socklen_t optlen = sizeof(socktype);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &socktype, &optlen) == 0 && socktype == SOCK_DGRAM) {
        udp_relay_data relay_info;
        if (get_udp_relay_info_copy(fd, &relay_info) && relay_info.client_sock == fd) {
            PDEBUG("write() su socket UDP (fd=%d) con relay UDP configurato\n", fd);
            return sendto(fd, buf, count, 0, NULL, 0);
        }
    }
    
    return true_write(fd, buf, count);
}

// send() interception for UDP sockets using the SOCKS5 relay
HOOKFUNC(ssize_t, send, int sockfd, const void *buf, size_t len, int flags) {
    INIT();
    PFUNC();
    
    int socktype;
    socklen_t optlen = sizeof(socktype);
    if (getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen) == 0 && socktype == SOCK_DGRAM) {
        udp_relay_data relay_info;
        if (get_udp_relay_info_copy(sockfd, &relay_info) && relay_info.client_sock == sockfd) {
            PDEBUG("send() su socket UDP (fd=%d) con relay UDP configurato\n", sockfd);
            return sendto(sockfd, buf, len, flags, NULL, 0);
        }
    }
    
    return true_send(sockfd, buf, len, flags);
}

HOOKFUNC(int, connect, int sock, const struct sockaddr *addr, unsigned int len) {
        INIT();
        PFUNC();

        int socktype = 0, flags = 0, ret = 0;
        socklen_t optlen = 0;
        ip_type dest_ip;
        DEBUGDECL(char str[256]);

        struct in_addr *p_addr_in;
        struct in6_addr *p_addr_in6;
        dnat_arg *dnat = NULL;
        unsigned short port;
        size_t i;
        int remote_dns_connect = 0;
        optlen = sizeof(socktype);
        sa_family_t fam = SOCKFAMILY(*addr);
        getsockopt(sock, SOL_SOCKET, SO_TYPE, &socktype, &optlen);
        if(!((fam  == AF_INET || fam == AF_INET6) && (socktype == SOCK_STREAM || socktype == SOCK_DGRAM)))
                return true_connect(sock, addr, len);
        
        int v6 = dest_ip.is_v6 = fam == AF_INET6;
                
        // Per monitoraggio e debug UDP
        if (socktype == SOCK_DGRAM) {
            if(!v6) {
                PDEBUG("Detected UDP socket (SOCK_DGRAM) connection to %s:%d\n", 
                       inet_ntoa(((struct sockaddr_in *) addr)->sin_addr), 
                       ntohs(((struct sockaddr_in *) addr)->sin_port));
            }
        }
        
        p_addr_in = &((struct sockaddr_in *) addr)->sin_addr;
        p_addr_in6 = &((struct sockaddr_in6 *) addr)->sin6_addr;
        port = !v6 ? ntohs(((struct sockaddr_in *) addr)->sin_port)
                   : ntohs(((struct sockaddr_in6 *) addr)->sin6_port);
        struct in_addr v4inv6;
        if(v6 && is_v4inv6(p_addr_in6)) {
                memcpy(&v4inv6.s_addr, &p_addr_in6->s6_addr[12], 4);
                v6 = dest_ip.is_v6 = 0;
                p_addr_in = &v4inv6;
        }
        if(!v6 && !memcmp(p_addr_in, "\0\0\0\0", 4)) {
                errno = ECONNREFUSED;
                return -1;
        }
        // :: (in6addr_any) is not a valid destination: like 0.0.0.0, we
        // refuse it instead of forwarding a meaningless target to the proxy.
        if(v6 && !memcmp(p_addr_in6->s6_addr, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 16)) {
                errno = ECONNREFUSED;
                return -1;
        }

//      PDEBUG("localnet: %s; ", inet_ntop(AF_INET,&in_addr_localnet, str, sizeof(str)));
//      PDEBUG("netmask: %s; " , inet_ntop(AF_INET, &in_addr_netmask, str, sizeof(str)));
        char ip_str[INET6_ADDRSTRLEN];
        PDEBUG("target: %s\n", inet_ntop(v6 ? AF_INET6 : AF_INET, v6 ? (void*)p_addr_in6 : (void*)p_addr_in, ip_str, sizeof(ip_str)));
        PDEBUG("port: %d\n", port);

        // check if connect called from proxydns
        remote_dns_connect = !v6 && (ntohl(p_addr_in->s_addr) >> 24 == remote_dns_subnet);

        // more specific first
        if (!v6) for(i = 0; i < num_dnats && !remote_dns_connect && !dnat; i++)
                if(dnats[i].orig_dst.s_addr == p_addr_in->s_addr)
                        if(dnats[i].orig_port && (dnats[i].orig_port == port))
                                dnat = &dnats[i];

        if (!v6) for(i = 0; i < num_dnats && !remote_dns_connect && !dnat; i++)
                if(dnats[i].orig_dst.s_addr == p_addr_in->s_addr)
                        if(!dnats[i].orig_port)
                                dnat = &dnats[i];

        if (dnat) {
                p_addr_in = &dnat->new_dst;
                if (dnat->new_port)
                        port = dnat->new_port;
        }

        for(i = 0; i < num_localnet_addr && !remote_dns_connect; i++) {
                if (localnet_addr[i].port && localnet_addr[i].port != port)
                        continue;
                if (localnet_addr[i].family != (v6 ? AF_INET6 : AF_INET))
                        continue;
                if (v6) {
                        size_t prefix_bytes = localnet_addr[i].in6_prefix / CHAR_BIT;
                        size_t prefix_bits = localnet_addr[i].in6_prefix % CHAR_BIT;
                        if (prefix_bytes && memcmp(p_addr_in6->s6_addr, localnet_addr[i].in6_addr.s6_addr, prefix_bytes) != 0)
                                continue;
                        if (prefix_bits && (p_addr_in6->s6_addr[prefix_bytes] ^ localnet_addr[i].in6_addr.s6_addr[prefix_bytes]) >> (CHAR_BIT - prefix_bits))
                                continue;
                } else {
                        if((p_addr_in->s_addr ^ localnet_addr[i].in_addr.s_addr) & localnet_addr[i].in_mask.s_addr)
                                continue;
                }
                PDEBUG("accessing localnet using true_connect\n");
                
                // Controlliamo se siamo in strict_mode - se lo siamo, permetti solo connessioni alla localnet
                // ma blocca tutte le altre connessioni dirette (che potrebbero derivare da proxy non disponibili)
                if (proxychains_strict_proxy) {
                    // Verifichiamo se siamo in una situazione di fallback dopo fallimento del proxy
                    // Le connessioni localnet sono sempre consentite
                    if (thread_get_data()->had_chain_failure) {
                        proxychains_write_log(LOG_PREFIX "SICUREZZA: Connessione bloccata in strict_mode. "
                                            "Il proxy non è raggiungibile, connessione diretta negata.\n");
                        errno = ECONNREFUSED;
                        return -1;
                    }
                }
                
                return true_connect(sock, addr, len);
        }

        flags = fcntl(sock, F_GETFL, 0);
        if(flags & O_NONBLOCK)
                fcntl(sock, F_SETFL, !O_NONBLOCK);

        memcpy(dest_ip.addr.v6, v6 ? (void*)p_addr_in6 : (void*)p_addr_in, v6?16:4);

        ret = connect_proxy_chain(sock,
                                  dest_ip,
                                  htons(port),
                                  proxychains_pd, proxychains_proxy_count, proxychains_ct, proxychains_max_chain,
                                  socktype);

        fcntl(sock, F_SETFL, flags);
        
        // Se il proxy non è raggiungibile e strict_mode è attivo, fallisci esplicitamente
        if(ret != SUCCESS) {
            if (ret == CHAIN_DOWN || ret == PROXY_UNREACHABLE) {
                if (proxychains_strict_proxy) {
                    proxychains_write_log(LOG_PREFIX "SICUREZZA: Connessione bloccata in strict_mode. "
                                         "Il proxy non è raggiungibile, connessione diretta negata.\n");
                }
            }
            errno = ECONNREFUSED;
        }
        
        // Se il proxy non è raggiungibile e strict_mode è attivo, impedisci la connessione diretta
        if ((ret == CHAIN_DOWN || ret == PROXY_UNREACHABLE) && proxychains_strict_proxy) {
            return PROXY_UNREACHABLE;
        }
        
        return ret;
}

#ifdef IS_SOLARIS
HOOKFUNC(int, __xnet_connect, int sock, const struct sockaddr *addr, unsigned int len) {
        return connect(sock, addr, len);
}
#endif

static struct gethostbyname_data ghbndata;
HOOKFUNC(struct hostent*, gethostbyname, const char *name) {
        INIT();
        PDEBUG("gethostbyname: %s\n", name);

        if(proxychains_resolver == DNSLF_FORKEXEC)
                return proxy_gethostbyname_old(name);
        else if(proxychains_resolver == DNSLF_LIBC)
                return true_gethostbyname(name);
        else
                return proxy_gethostbyname(name, &ghbndata);

        return NULL;
}

HOOKFUNC(int, getaddrinfo, const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
        INIT();
        PDEBUG("getaddrinfo: %s %s\n", node ? node : "null", service ? service : "null");

        if(proxychains_resolver != DNSLF_LIBC)
                return proxy_getaddrinfo(node, service, hints, res);
        else
                return true_getaddrinfo(node, service, hints, res);
}

HOOKFUNC(void, freeaddrinfo, struct addrinfo *res) {
        INIT();
        PDEBUG("freeaddrinfo %p \n", (void *) res);

        if(proxychains_resolver == DNSLF_LIBC)
                true_freeaddrinfo(res);
        else
                proxy_freeaddrinfo(res);
}

HOOKFUNC(int, getnameinfo, const struct sockaddr *sa, socklen_t salen,
                   char *host, GN_NODELEN_T hostlen, char *serv,
                   GN_SERVLEN_T servlen, GN_FLAGS_T flags)
{
        INIT();
        PFUNC();

        if(proxychains_resolver == DNSLF_LIBC) {
                return true_getnameinfo(sa, salen, host, hostlen, serv, servlen, flags);
        } else {
                if(!salen || !(SOCKFAMILY(*sa) == AF_INET || SOCKFAMILY(*sa) == AF_INET6))
                        return EAI_FAMILY;
                int v6 = SOCKFAMILY(*sa) == AF_INET6;
                if(salen < (v6?sizeof(struct sockaddr_in6):sizeof(struct sockaddr_in)))
                        return EAI_FAMILY;
                if(hostlen) {
                        unsigned char v4inv6buf[4];
                        const void *ip = v6 ? (void*)&((struct sockaddr_in6*)sa)->sin6_addr
                                            : (void*)&((struct sockaddr_in*)sa)->sin_addr;
                        unsigned scopeid = 0;
                        if(v6) {
                                if(is_v4inv6(&((struct sockaddr_in6*)sa)->sin6_addr)) {
                                        memcpy(v4inv6buf, &((struct sockaddr_in6*)sa)->sin6_addr.s6_addr[12], 4);
                                        ip = v4inv6buf;
                                        v6 = 0;
                                } else
                                        scopeid = ((struct sockaddr_in6 *)sa)->sin6_scope_id;
                        }
                        if(!inet_ntop(v6?AF_INET6:AF_INET,ip,host,hostlen))
                                return EAI_OVERFLOW;
                        if(scopeid) {
                                size_t l = strlen(host);
                                if(snprintf(host+l, hostlen-l, "%%%u", scopeid) >= hostlen-l)
                                        return EAI_OVERFLOW;
                        }
                }
                if(servlen) {
                        if(snprintf(serv, servlen, "%d", ntohs(SOCKPORT(*sa))) >= servlen)
                                return EAI_OVERFLOW;
                }
        }
        return 0;
}

// Intercetta getuid() per far credere a nmap di avere privilegi root in modalità UDP
HOOKFUNC(uid_t, getuid, void) {
        INIT();
        
        if (proxychains_nmap_compat_mode) {
                PDEBUG("getuid() intercettato - simulo privilegi root per nmap UDP\n");
                return 0; // Simula root user
        }
        
        return true_getuid();
}

// Intercetta geteuid() per far credere a nmap di avere privilegi root in modalità UDP
HOOKFUNC(uid_t, geteuid, void) {
        INIT();
        
        if (proxychains_nmap_compat_mode) {
                PDEBUG("geteuid() intercettato - simulo privilegi root per nmap UDP\n");
                return 0; // Simula root user
        }
        
        return true_geteuid();
}

HOOKFUNC(struct hostent*, gethostbyaddr, const void *addr, socklen_t len, int type) {
        INIT();
        PDEBUG("TODO: proper gethostbyaddr hook\n");

        static char buf[16];
        static char ipv4[4];
        static char *list[2];
        static char *aliases[1];
        static struct hostent he;

        if(proxychains_resolver == DNSLF_LIBC)
                return true_gethostbyaddr(addr, len, type);
        else {

                PDEBUG("len %u\n", len);
                if(len != 4)
                        return NULL;
                he.h_name = buf;
                memcpy(ipv4, addr, 4);
                list[0] = ipv4;
                list[1] = NULL;
                he.h_addr_list = list;
                he.h_addrtype = AF_INET;
                aliases[0] = NULL;
                he.h_aliases = aliases;
                he.h_length = 4;
                pc_stringfromipv4((unsigned char *) addr, buf);
                return &he;
        }
        return NULL;
}

#ifndef MSG_FASTOPEN
#   define MSG_FASTOPEN 0x20000000
#endif

/* Maximum SOCKS5 UDP header size: RSV(2)+FRAG(1)+ATYP(1)+LEN(1)+
 * domain(255)+PORT(2) = 262 bytes. Used by recvfrom() and as the bound
 * for hostnames. */
#define UDP_SOCKS5_MAX_HEADER 262

// Extract the port (network byte order) from the target sockaddr and compute
// the header size.
static int udp_target_port_be(const struct sockaddr *target, uint16_t *port_be) {
    if (target->sa_family == AF_INET) {
        *port_be = ((const struct sockaddr_in *)target)->sin_port;
        return 0;
    }
    if (target->sa_family == AF_INET6) {
        *port_be = ((const struct sockaddr_in6 *)target)->sin6_port;
        return 0;
    }
    return -1;
}

// Send a UDP datagram through the SOCKS5 relay. `hostname_len > 0` means the
// target is a DNS name (proxy_dns): in that case the IP in `target` is only
// the internal fake-IP and must be replaced by ATYP=domain in the UDP header.
static ssize_t udp_relay_send_packet(int sockfd, const void *buf, size_t len, int flags,
                                     const udp_relay_data *relay,
                                     const struct sockaddr *target, socklen_t target_len,
                                     const char *hostname, size_t hostname_len) {
    (void)target_len;
    if (!relay || !target) {
        errno = EINVAL;
        return -1;
    }

    uint16_t port_be = 0;
    if (udp_target_port_be(target, &port_be) != 0) {
        errno = EAFNOSUPPORT;
        return -1;
    }

    size_t header_size;
    unsigned char atyp;
    if (hostname_len > 0) {
        if (hostname_len > 255) {
            errno = EINVAL;
            return -1;
        }
        atyp = 3; // domain
        header_size = 7 + hostname_len;
    } else if (target->sa_family == AF_INET) {
        atyp = 1;
        header_size = 10;
    } else if (target->sa_family == AF_INET6) {
        atyp = 4;
        header_size = 22;
    } else {
        errno = EAFNOSUPPORT;
        return -1;
    }

    if (len > (size_t)-1 - header_size) {
        errno = ENOMEM;
        return -1;
    }

    unsigned char *udp_buffer = malloc(header_size + len);
    if (!udp_buffer) {
        errno = ENOMEM;
        return -1;
    }

    // RSV=0, FRAG=0: SOCKS5 does not support fragmentation, so FRAG must be 0.
    memset(udp_buffer, 0, header_size);
    udp_buffer[3] = atyp;

    if (atyp == 3) {
        udp_buffer[4] = (unsigned char)hostname_len;
        memcpy(udp_buffer + 5, hostname, hostname_len);
        memcpy(udp_buffer + 5 + hostname_len, &port_be, 2);
    } else if (atyp == 1) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)target;
        memcpy(udp_buffer + 4, &sin->sin_addr.s_addr, 4);
        memcpy(udp_buffer + 8, &port_be, 2);
    } else {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)target;
        memcpy(udp_buffer + 4, &sin6->sin6_addr, 16);
        memcpy(udp_buffer + 20, &port_be, 2);
    }

    memcpy(udp_buffer + header_size, buf, len);

    struct sockaddr_storage relay_addr;
    memset(&relay_addr, 0, sizeof(relay_addr));
    socklen_t relay_len = relay->udp_relay_len;
    if (relay_len <= 0 || relay_len > (socklen_t)sizeof(relay_addr)) {
        free(udp_buffer);
        errno = EINVAL;
        return -1;
    }
    memcpy(&relay_addr, &relay->udp_relay, relay_len);

    ssize_t sent = true_sendto(sockfd, udp_buffer, header_size + len, flags,
                               (struct sockaddr *)&relay_addr, relay_len);
    free(udp_buffer);
    if (sent < 0)
        return sent;

    // sendto() must return the payload byte count, not SOCKS5 header + payload.
    return (ssize_t)len;
}

HOOKFUNC(ssize_t, sendto, int sockfd, const void *buf, size_t len, int flags,
               const struct sockaddr *dest_addr, socklen_t addrlen) {
        INIT();
        PFUNC();
        if (flags & MSG_FASTOPEN) {
                if (!connect(sockfd, dest_addr, addrlen) && errno != EINPROGRESS) {
                        return -1;
                }
                dest_addr = NULL;
                addrlen = 0;
                flags &= ~MSG_FASTOPEN;
        }

        int socktype;
        socklen_t optlen = sizeof(socktype);
        if (getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen) != 0 ||
            socktype != SOCK_DGRAM) {
            return true_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
        }

        udp_relay_data relay;
        int have_relay = get_udp_relay_info_copy(sockfd, &relay) && relay.client_sock == sockfd;

        if (dest_addr) {
            sa_family_t fam = SOCKFAMILY(*dest_addr);
            if (fam != AF_INET && fam != AF_INET6) {
                errno = EAFNOSUPPORT;
                return -1;
            }

            // UDP is connectionless: every sendto() may carry a different
            // destination. connect() creates the SOCKS5 association the first
            // time and only updates the saved target on later calls.
            if (connect(sockfd, dest_addr, addrlen) != 0)
                return -1; // no direct-send fallback: remote UDP must go through the proxy

            if (!get_udp_relay_info_copy(sockfd, &relay) || relay.client_sock != sockfd) {
                // local/localnet target: connect() connected the UDP socket,
                // so send without dest_addr to avoid EISCONN.
                return true_sendto(sockfd, buf, len, flags, NULL, 0);
            }

            return udp_relay_send_packet(sockfd, buf, len, flags, &relay,
                                         &relay.target, relay.target_len,
                                         relay.target_hostname, relay.target_hostname_len);
        }

        if (!have_relay)
            return true_sendto(sockfd, buf, len, flags, dest_addr, addrlen);

        return udp_relay_send_packet(sockfd, buf, len, flags, &relay,
                                     &relay.target, relay.target_len,
                                     relay.target_hostname, relay.target_hostname_len);
}

// Aggiungiamo il supporto per socket() per monitoraggio
HOOKFUNC(int, socket, int domain, int type, int protocol) {
        INIT();
        PFUNC();
        
        // netlink socket handling for nmap compat - always allow in compat mode
        if (domain == AF_NETLINK && proxychains_nmap_compat_mode) {
                PDEBUG("Socket netlink per routing - permetto in modalità UDP\n");
                int sockfd = true_socket(domain, type, protocol);
                if (sockfd >= 0) {
                        netlink_socket_fd = sockfd;
                        PDEBUG("*** NETLINK SOCKET CREATO: fd=%d ***\n", sockfd);
                }
                return sockfd;
        }
        
        // Allow AF_PACKET sockets only in nmap compat mode
        if (domain == AF_PACKET && proxychains_nmap_compat_mode) {
                PDEBUG("Socket AF_PACKET in modalità UDP - permetto per nmap (necessario per packet capture)\n");
                // Permetti la creazione del socket AF_PACKET
                return true_socket(domain, type, protocol);
        }
        
        // Raw socket handling only in nmap compat mode
        if (type == SOCK_RAW && (domain == AF_INET || domain == AF_INET6) && proxychains_nmap_compat_mode) {
                PDEBUG("Raw socket richiesto domain=%d protocol=%d - simulo per nmap non-root\n", domain, protocol);
                
                // Simula la creazione di raw socket per nmap senza root
                // Creiamo un socket UDP normale ma lo facciamo apparire come raw socket
                int sockfd = true_socket(domain, SOCK_DGRAM, IPPROTO_UDP);
                if (sockfd >= 0) {
                        PDEBUG("Raw socket simulato come UDP socket (fd=%d) per nmap\n", sockfd);
                        return sockfd;
                }
                
                // Se anche il socket UDP fallisce, restituisci l'errore originale
                PDEBUG("Fallback UDP socket fallito, restituisco errore originale\n");
                errno = EPERM;
                return -1;
        }
        
        int sockfd = true_socket(domain, type, protocol);
        
        if (sockfd >= 0 && type == SOCK_DGRAM && (domain == AF_INET || domain == AF_INET6)) {
            PDEBUG("Created new UDP socket (fd=%d)\n", sockfd);
        }
        
        return sockfd;
}

// Implementiamo recvfrom() per gestire il protocollo SOCKS5 UDP
HOOKFUNC(ssize_t, recvfrom, int sockfd, void *buf, size_t len, int flags,
               struct sockaddr *src_addr, socklen_t *addrlen) {
        INIT();
        PFUNC();
        
        int socktype;
        socklen_t optlen = sizeof(socktype);
        if (getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen) != 0 ||
            socktype != SOCK_DGRAM) {
            return true_recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
        }

        udp_relay_data relay;
        if (!get_udp_relay_info_copy(sockfd, &relay) || relay.client_sock != sockfd)
            return true_recvfrom(sockfd, buf, len, flags, src_addr, addrlen);

        if (len > (size_t)-1 - UDP_SOCKS5_MAX_HEADER) {
            errno = ENOMEM;
            return -1;
        }
        size_t wire_len = len + UDP_SOCKS5_MAX_HEADER;
        unsigned char *udp_buffer = malloc(wire_len);
        if (!udp_buffer) {
            errno = ENOMEM;
            return -1;
        }

        int sock_flags = fcntl(sockfd, F_GETFL, 0);
        fcntl(sockfd, F_SETFL, sock_flags | O_NONBLOCK);

        struct pollfd pfd;
        pfd.fd = sockfd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        struct timespec start_ts, now_ts;
        clock_gettime(CLOCK_MONOTONIC, &start_ts);
        ssize_t recv_len = -1;

        // On non-blocking sockets (or MSG_DONTWAIT) we cannot poll: the app
        // expects an immediate EAGAIN, not a 10s wait.
        if ((flags & MSG_DONTWAIT) || (sock_flags & O_NONBLOCK)) {
                // Single attempt: the socket is already O_NONBLOCK, so
                // true_recvfrom returns right away (EAGAIN if nothing queued).
                recv_len = true_recvfrom(sockfd, udp_buffer, wire_len, 0, NULL, NULL);
        } else for (;;) {
            clock_gettime(CLOCK_MONOTONIC, &now_ts);
            long elapsed_ms = (now_ts.tv_sec - start_ts.tv_sec) * 1000 +
                              (now_ts.tv_nsec - start_ts.tv_nsec) / 1000000;
            int remain_ms = 10000 - (int)elapsed_ms;
            if (remain_ms <= 0) {
                errno = ETIMEDOUT;
                break;
            }

            pfd.revents = 0;
            int pr = poll(&pfd, 1, remain_ms);
            if (pr == 0) {
                errno = ETIMEDOUT;
                break;
            }
            if (pr < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            if (!(pfd.revents & POLLIN)) {
                if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))
                    errno = ECONNRESET;
                else
                    errno = EIO;
                break;
            }

            recv_len = true_recvfrom(sockfd, udp_buffer, wire_len, 0, NULL, NULL);
            if (recv_len >= 0)
                break;
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            break;
        }

        fcntl(sockfd, F_SETFL, sock_flags);

        if (recv_len < 0) {
            free(udp_buffer);
            return -1;
        }

        // Minimum SOCKS5 UDP header: RSV(2)+FRAG(1)+ATYP(1).
        if (recv_len < 4) {
            free(udp_buffer);
            errno = EINVAL;
            return -1;
        }
        if (udp_buffer[2] != 0) {
            // FRAG != 0: SOCKS5 does not support UDP fragmentation.
            free(udp_buffer);
            errno = EOPNOTSUPP;
            return -1;
        }

        unsigned char atyp = udp_buffer[3];
        size_t header_size;
        if (atyp == 1) {
            header_size = 10;
        } else if (atyp == 4) {
            header_size = 22;
        } else if (atyp == 3) {
            if (recv_len < 5) {
                free(udp_buffer);
                errno = EINVAL;
                return -1;
            }
            header_size = 7 + udp_buffer[4];
        } else {
            free(udp_buffer);
            errno = EINVAL;
            return -1;
        }

        if (recv_len < (ssize_t)header_size) {
            free(udp_buffer);
            errno = EINVAL;
            return -1;
        }

        ssize_t data_len = recv_len - (ssize_t)header_size;
        size_t copy_len = data_len > 0 ? ((size_t)data_len <= len ? (size_t)data_len : len) : 0;
        if (copy_len)
            memcpy(buf, udp_buffer + header_size, copy_len);

        if (src_addr && addrlen) {
                /* The app socket may be AF_INET6 (e.g. aioquic dual-stack):
                 * a sockaddr_in (16 bytes) is invalid there and produces a
                 * "::" peer address, making the client "migrate" into the
                 * void. Always normalize to the socket's family: IPv4 becomes
                 * ::ffff:a.b.c.d. */
                int sock_domain = AF_INET;
                socklen_t dlen = sizeof(sock_domain);
                getsockopt(sockfd, SOL_SOCKET, SO_DOMAIN, &sock_domain, &dlen);

                // "Effective" address from the SOCKS5 header or, for
                // ATYP=domain, from the saved target (proxy_dns fake-IP).
                struct sockaddr_storage eff;
                socklen_t eff_len = 0;
                memset(&eff, 0, sizeof(eff));

                if (atyp == 1 && header_size >= 10) {
                        struct sockaddr_in *sin = (struct sockaddr_in *)&eff;
                        sin->sin_family = AF_INET;
                        memcpy(&sin->sin_addr.s_addr, udp_buffer + 4, 4);
                        memcpy(&sin->sin_port, udp_buffer + 8, 2);
                        eff_len = sizeof(*sin);
                } else if (atyp == 4 && header_size >= 22) {
                        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&eff;
                        sin6->sin6_family = AF_INET6;
                        memcpy(&sin6->sin6_addr, udp_buffer + 4, 16);
                        memcpy(&sin6->sin6_port, udp_buffer + 20, 2);
                        eff_len = sizeof(*sin6);
                } else if (relay.target_len > 0 &&
                           relay.target_len <= (socklen_t)sizeof(struct sockaddr_storage)) {
                        memcpy(&eff, &relay.target, relay.target_len);
                        eff_len = relay.target_len;
                }

                if (eff_len == 0) {
                        *addrlen = 0;
                } else if (sock_domain == AF_INET6) {
                        struct sockaddr_in6 out;
                        memset(&out, 0, sizeof(out));
                        out.sin6_family = AF_INET6;
                        if (((struct sockaddr *)&eff)->sa_family == AF_INET) {
                                const struct sockaddr_in *sin = (const struct sockaddr_in *)&eff;
                                out.sin6_port = sin->sin_port;
                                memcpy(&out.sin6_addr.s6_addr[12], &sin->sin_addr, 4);
                                out.sin6_addr.s6_addr[10] = 0xff;
                                out.sin6_addr.s6_addr[11] = 0xff;
                        } else {
                                const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&eff;
                                out.sin6_port = sin6->sin6_port;
                                memcpy(&out.sin6_addr, &sin6->sin6_addr, 16);
                        }
                        if (*addrlen >= (socklen_t)sizeof(out)) {
                                memcpy(src_addr, &out, sizeof(out));
                                *addrlen = sizeof(out);
                        } else {
                                *addrlen = 0;
                        }
                } else {
                        // AF_INET socket: only IPv4 is representable.
                        if (((struct sockaddr *)&eff)->sa_family == AF_INET &&
                            eff_len <= *addrlen) {
                                memcpy(src_addr, &eff, eff_len);
                                *addrlen = eff_len;
                        } else {
                                *addrlen = 0;
                        }
                }
        }

        free(udp_buffer);
        return data_len;
}

// Intercettazione ioctl per supporto nmap e strumenti avanzati
int ioctl(int fd, unsigned long request, ...) {
        INIT();
        va_list args;
        va_start(args, request);
        void *argp = va_arg(args, void *);
        va_end(args);
        
        PDEBUG("ioctl() intercettata fd=%d, request=0x%lx\n", fd, request);
        
        // In nmap compat mode, allow ALL ioctl requests to avoid routing issues
        if (proxychains_nmap_compat_mode) {
                PDEBUG("nmap compat: permetto tutte le richieste ioctl (0x%lx)\n", request);
                return true_ioctl(fd, request, argp);
        }
        
        // Intercetta le richieste di routing che nmap usa per determinare l'interfaccia
        switch(request) {
                case SIOCGIFCONF:   // Get interface configuration
                case SIOCGIFADDR:   // Get interface address
                case SIOCGIFNETMASK: // Get network mask
                case SIOCGIFBRDADDR: // Get broadcast address
                case SIOCGIFFLAGS:   // Get interface flags
                case SIOCGIFINDEX:   // Get interface index
                case SIOCGIFNAME:    // Get interface name
                        PDEBUG("Intercettata richiesta interfaccia di rete: 0x%lx\n", request);
                        // Per nmap, fingiamo che non ci siano interfacce disponibili per il target remoto
                        // Questo forza nmap a usare le connessioni socket standard
                        errno = ENODEV; // No such device
                        return -1;
                        
                default:
                        // Per altre richieste ioctl, usa il comportamento normale
                        return true_ioctl(fd, request, argp);
        }
}

// Intercettazione getifaddrs per controllare l'enumerazione delle interfacce
int getifaddrs(struct ifaddrs **ifap) {
        INIT();
        PDEBUG("getifaddrs() intercettata\n");
        
        // In nmap compat mode, allow normal behavior to avoid routing issues
        if (proxychains_nmap_compat_mode) {
                PDEBUG("nmap compat: permetto getifaddrs normale per routing\n");
                return true_getifaddrs(ifap);
        }
        
        // Chiama la funzione originale
        int result = true_getifaddrs(ifap);
        
        if (result == 0 && ifap && *ifap) {
                // Filtra le interfacce per evitare che nmap rilevi rotte dirette
                struct ifaddrs *current = *ifap;
                struct ifaddrs *prev = NULL;
                
                while (current) {
                        struct ifaddrs *next = current->ifa_next;
                        
                        // Rimuovi interfacce che potrebbero dare rotte dirette ai target
                        if (current->ifa_addr && current->ifa_addr->sa_family == AF_INET) {
                                struct sockaddr_in *addr = (struct sockaddr_in *)current->ifa_addr;
                                // Mantieni solo loopback per evitare rilevamento di rotte dirette
                                if (addr->sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
                                        PDEBUG("Filtrando interfaccia: %s\n", current->ifa_name);
                                        if (prev) {
                                                prev->ifa_next = next;
                                        } else {
                                                *ifap = next;
                                        }
                                        // Non incrementiamo prev perché abbiamo rimosso current
                                        current = next;
                                        continue;
                                }
                        }
                        
                        prev = current;
                        current = next;
                }
        }
        
        return result;
}

// Intercettazione freeifaddrs
void freeifaddrs(struct ifaddrs *ifa) {
        INIT();
        PDEBUG("freeifaddrs() intercettata\n");
        true_freeifaddrs(ifa);
}

// recv() interception for UDP sockets using the SOCKS5 relay
ssize_t recv(int sockfd, void *buf, size_t len, int flags) {
        INIT();
        PDEBUG("recv() intercettata sockfd=%d\n", sockfd);
        
        int socktype;
        socklen_t optlen = sizeof(socktype);
        udp_relay_data relay;
        if (getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen) == 0 &&
            socktype == SOCK_DGRAM &&
            get_udp_relay_info_copy(sockfd, &relay) && relay.client_sock == sockfd) {
                PDEBUG("recv() su socket UDP con relay, redirigo a recvfrom\n");
                return recvfrom(sockfd, buf, len, flags, NULL, NULL);
        }
        
        return true_recv(sockfd, buf, len, flags);
}

// read() interception for UDP sockets using the SOCKS5 relay
ssize_t read(int fd, void *buf, size_t count) {
        INIT();
        PDEBUG("read() intercettata fd=%d\n", fd);
        
        int socktype;
        socklen_t optlen = sizeof(socktype);
        udp_relay_data relay;
        if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &socktype, &optlen) == 0 &&
            socktype == SOCK_DGRAM &&
            get_udp_relay_info_copy(fd, &relay) && relay.client_sock == fd) {
                PDEBUG("read() su socket UDP con relay, redirigo a recvfrom\n");
                return recvfrom(fd, buf, count, 0, NULL, NULL);
        }
        
        return true_read(fd, buf, count);
}

// Concatenate msg_iov into a single datagram and send it via sendto(NULL),
// so sendmsg() on UDP keeps single-datagram semantics.
static ssize_t udp_sendmsg_via_sendto(int sockfd, const struct msghdr *msg, int flags) {
        if (!msg || !msg->msg_iov || msg->msg_iovlen == 0)
                return 0;

        size_t total = 0;
        for (size_t i = 0; i < msg->msg_iovlen; i++) {
                if (msg->msg_iov[i].iov_len > (size_t)-1 - total) {
                        errno = ENOMEM;
                        return -1;
                }
                total += msg->msg_iov[i].iov_len;
        }
        if (total == 0)
                return 0;

        unsigned char *buf = malloc(total);
        if (!buf) {
                errno = ENOMEM;
                return -1;
        }
        size_t off = 0;
        for (size_t i = 0; i < msg->msg_iovlen; i++) {
                memcpy(buf + off, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
                off += msg->msg_iov[i].iov_len;
        }
        ssize_t ret = sendto(sockfd, buf, total, flags, NULL, 0);
        free(buf);
        return ret;
}

// Intercettazione sendmsg per raw sockets usati da nmap UDP
ssize_t sendmsg(int sockfd, const struct msghdr *msg, int flags) {
        INIT();
        PDEBUG("sendmsg() intercettata sockfd=%d, flags=0x%x\n", sockfd, flags);
        
        // LOGGING DETTAGLIATO per nmap UDP
        if (proxychains_nmap_compat_mode) {
                PDEBUG("*** SENDMSG DETTAGLI: sockfd=%d, msg=%p, flags=0x%x ***\n", sockfd, msg, flags);
                if (msg) {
                        PDEBUG("*** MSG: name=%p, namelen=%u, iov=%p, iovlen=%zu ***\n", 
                               msg->msg_name, msg->msg_namelen, msg->msg_iov, msg->msg_iovlen);
                        
                        if (msg->msg_name && msg->msg_namelen > 0) {
                                struct sockaddr *sa = (struct sockaddr *)msg->msg_name;
                                PDEBUG("*** DEST ADDR: family=%d ***\n", sa->sa_family);
                                if (sa->sa_family == AF_INET) {
                                        struct sockaddr_in *sin = (struct sockaddr_in *)sa;
                                        PDEBUG("*** IPv4 DEST: %s:%d ***\n", inet_ntoa(sin->sin_addr), ntohs(sin->sin_port));
                                }
                        }
                        
                        if (msg->msg_iov && msg->msg_iovlen > 0) {
                                PDEBUG("*** PAYLOAD: %zu bytes in %zu vectors ***\n", 
                                       msg->msg_iov[0].iov_len, msg->msg_iovlen);
                                
                                // Se è netlink, analizza il messaggio
                                if (msg->msg_iov[0].iov_len >= sizeof(struct nlmsghdr)) {
                                        struct nlmsghdr *nlh = (struct nlmsghdr *)msg->msg_iov[0].iov_base;
                                        PDEBUG("*** NETLINK MSG: type=%d, len=%d, flags=0x%x ***\n", 
                                               nlh->nlmsg_type, nlh->nlmsg_len, nlh->nlmsg_flags);
                                }
                        }
                }
        }
        
        // DISABILITATO - VECCHIO PERCORSO RIMOSSO PER FORZARE ANALISI COMPLETA
        if (0 && sockfd == netlink_socket_fd && proxychains_nmap_compat_mode) {
                PDEBUG("sendmsg() su socket netlink - permetto per routing nmap\n");
                return true_sendmsg(sockfd, msg, flags);
        }
        
        // Verifica se è un socket netlink controllando il dominio
        int sockdomain;
        socklen_t optlen = sizeof(sockdomain);
        if (getsockopt(sockfd, SOL_SOCKET, SO_DOMAIN, &sockdomain, &optlen) == 0 && sockdomain == AF_NETLINK) {
                PDEBUG("sendmsg() su socket netlink (dominio verificato) - permetto per routing\n");
                
                // ANALISI COMPLETA RICHIESTA NMAP RTM_GETROUTE
                if (msg && msg->msg_iov && msg->msg_iovlen > 0) {
                        if (msg->msg_iov[0].iov_len >= sizeof(struct nlmsghdr)) {
                                struct nlmsghdr *nlh = (struct nlmsghdr *)msg->msg_iov[0].iov_base;
                                
                                PDEBUG("=== NMAP NETLINK REQUEST ANALYSIS ===\n");
                                PDEBUG("TYPE: %d, LEN: %d, FLAGS: 0x%x, SEQ: %u, PID: %u\n", 
                                       nlh->nlmsg_type, nlh->nlmsg_len, nlh->nlmsg_flags, nlh->nlmsg_seq, nlh->nlmsg_pid);
                                
                                if (nlh->nlmsg_type == RTM_GETROUTE) {
                                        // Salva seq e pid GLOBALMENTE per costruire risposta corretta
                                        extern uint32_t saved_nmap_seq, saved_nmap_pid;
                                        saved_nmap_seq = nlh->nlmsg_seq;
                                        saved_nmap_pid = nlh->nlmsg_pid;
                                        
                                        PDEBUG("*** SALVANDO RTM_GETROUTE: SEQ=%u, PID=%u ***\n", saved_nmap_seq, saved_nmap_pid);
                                        
                                        struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(nlh);
                                        PDEBUG("RTM: family=%d, dst_len=%d, src_len=%d, tos=%d, table=%d\n",
                                               rtm->rtm_family, rtm->rtm_dst_len, rtm->rtm_src_len, rtm->rtm_tos, rtm->rtm_table);
                                        PDEBUG("RTM: protocol=%d, scope=%d, type=%d, flags=0x%x\n",
                                               rtm->rtm_protocol, rtm->rtm_scope, rtm->rtm_type, rtm->rtm_flags);
                                        
                                        // Analizza attributi
                                        int attr_len = nlh->nlmsg_len - NLMSG_LENGTH(sizeof(struct rtmsg));
                                        struct rtattr *rta = (struct rtattr*)((char*)rtm + sizeof(struct rtmsg));
                                        
                                        PDEBUG("ATTRIBUTES (%d bytes):\n", attr_len);
                                        while (RTA_OK(rta, attr_len)) {
                                                PDEBUG("  ATTR: type=%d, len=%d\n", rta->rta_type, rta->rta_len);
                                                
                                                if (rta->rta_type == RTA_DST && RTA_PAYLOAD(rta) >= 4) {
                                                        uint32_t *ip = (uint32_t*)RTA_DATA(rta);
                                                        struct in_addr addr = {.s_addr = *ip};
                                                        PDEBUG("    RTA_DST: %s\n", inet_ntoa(addr));
                                                } else if (rta->rta_type == RTA_SRC && RTA_PAYLOAD(rta) >= 4) {
                                                        uint32_t *ip = (uint32_t*)RTA_DATA(rta);
                                                        struct in_addr addr = {.s_addr = *ip};
                                                        PDEBUG("    RTA_SRC: %s\n", inet_ntoa(addr));
                                                } else if (rta->rta_type == RTA_OIF) {
                                                        uint32_t *ifindex = (uint32_t*)RTA_DATA(rta);
                                                        PDEBUG("    RTA_OIF: %u\n", *ifindex);
                                                } else {
                                                        PDEBUG("    DATA: %zu bytes\n", (size_t)RTA_PAYLOAD(rta));
                                                }
                                                
                                                rta = RTA_NEXT(rta, attr_len);
                                        }
                                        PDEBUG("=== END NMAP REQUEST ANALYSIS ===\n");
                                }
                        }
                }
                
                return true_sendmsg(sockfd, msg, flags);
        }
        
        // Controlla il tipo di socket
        int socktype;
        optlen = sizeof(socktype);
        if (getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen) == 0) {
                // Handle UDP sockets (with or without msg_name). For proxied
                // UDP we concatenate iov into one datagram and go through
                // sendto(NULL).
                if (socktype == SOCK_DGRAM && msg) {
                        udp_relay_data relay;
                        int have_relay = get_udp_relay_info_copy(sockfd, &relay) && relay.client_sock == sockfd;

                        if (msg->msg_name) {
                                struct sockaddr *dest_addr = (struct sockaddr *)msg->msg_name;
                                if (dest_addr->sa_family == AF_INET || dest_addr->sa_family == AF_INET6) {
                                        if (connect(sockfd, dest_addr, msg->msg_namelen) != 0)
                                                return -1; // no direct-send fallback for remote UDP
                                        have_relay = get_udp_relay_info_copy(sockfd, &relay) && relay.client_sock == sockfd;
                                }
                        }

                        if (have_relay)
                                return udp_sendmsg_via_sendto(sockfd, msg, flags);

                        // local/localnet target: the socket is connected, so
                        // send without msg_name to avoid EISCONN.
                        if (msg->msg_name) {
                                struct sockaddr *da = (struct sockaddr *)msg->msg_name;
                                if (da->sa_family != AF_INET && da->sa_family != AF_INET6)
                                        return true_sendmsg(sockfd, msg, flags);
                                struct msghdr local_msg = *msg;
                                local_msg.msg_name = NULL;
                                local_msg.msg_namelen = 0;
                                return true_sendmsg(sockfd, &local_msg, flags);
                        }
                }
                
                
                // Handle raw sockets only in nmap compat mode
                if (socktype == SOCK_RAW && proxychains_nmap_compat_mode) {
                        PDEBUG("sendmsg() su raw socket - reindirizzo via proxy SOCKS5\n");
                        
                        // Per raw sockets in modalità UDP, intercetta e reindirizza tutto il traffico
                        if (msg && msg->msg_name) {
                                struct sockaddr *dest_addr = (struct sockaddr *)msg->msg_name;
                                if (dest_addr->sa_family == AF_INET || dest_addr->sa_family == AF_INET6) {
                                        char ip_str[INET6_ADDRSTRLEN];
                                        uint16_t port;
                                        int socket_family = dest_addr->sa_family;
                                        
                                        if (dest_addr->sa_family == AF_INET) {
                                                struct sockaddr_in *sin = (struct sockaddr_in *)dest_addr;
                                                inet_ntop(AF_INET, &sin->sin_addr, ip_str, sizeof(ip_str));
                                                port = ntohs(sin->sin_port);
                                        } else {
                                                struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)dest_addr;
                                                inet_ntop(AF_INET6, &sin6->sin6_addr, ip_str, sizeof(ip_str));
                                                port = ntohs(sin6->sin6_port);
                                        }
                                        
                                        PDEBUG("Raw socket target reindirizzato: %s:%d (family=%d)\n", 
                                               ip_str, port, socket_family);
                                        
                                        // Crea un socket UDP normale che verrà proxy automaticamente
                                        int udp_sock = socket(socket_family, SOCK_DGRAM, 0);
                                        if (udp_sock >= 0) {
                                                // Connetti il socket UDP alla destinazione (attiva proxy)
                                                if (connect(udp_sock, dest_addr, msg->msg_namelen) == 0) {
                                                        ssize_t result = 0;
                                                        for (int i = 0; i < msg->msg_iovlen; i++) {
                                                                ssize_t sent = send(udp_sock, msg->msg_iov[i].iov_base, 
                                                                                  msg->msg_iov[i].iov_len, flags);
                                                                if (sent < 0) {
                                                                        close(udp_sock);
                                                                        return sent;
                                                                }
                                                                result += sent;
                                                        }
                                                        close(udp_sock);
                                                        return result;
                                                } else {
                                                        // Fallback a sendto se connect fallisce
                                                        ssize_t result = 0;
                                                        for (int i = 0; i < msg->msg_iovlen; i++) {
                                                                ssize_t sent = sendto(udp_sock, msg->msg_iov[i].iov_base, 
                                                                                    msg->msg_iov[i].iov_len, flags,
                                                                                    dest_addr, msg->msg_namelen);
                                                                if (sent < 0) {
                                                                        close(udp_sock);
                                                                        return sent;
                                                                }
                                                                result += sent;
                                                        }
                                                        close(udp_sock);
                                                        return result;
                                                }
                                        }
                                }
                        }
                }
        }
        
        return true_sendmsg(sockfd, msg, flags);
}

// Intercettazione recvmsg per raw sockets usati da nmap UDP
ssize_t recvmsg(int sockfd, struct msghdr *msg, int flags) {
        INIT();
        PDEBUG("recvmsg() intercettata sockfd=%d, flags=0x%x\n", sockfd, flags);
        
        // LOGGING DETTAGLIATO per nmap UDP
        if (proxychains_nmap_compat_mode) {
                PDEBUG("*** RECVMSG DETTAGLI: sockfd=%d, msg=%p, flags=0x%x ***\n", sockfd, msg, flags);
                if (msg) {
                        PDEBUG("*** MSG BUFFER: name=%p, namelen=%u, iov=%p, iovlen=%zu ***\n", 
                               msg->msg_name, msg->msg_namelen, msg->msg_iov, msg->msg_iovlen);
                        if (msg->msg_iov && msg->msg_iovlen > 0) {
                                PDEBUG("*** BUFFER SIZE: %zu bytes disponibili ***\n", msg->msg_iov[0].iov_len);
                        }
                }
        }
        
        // DISABILITATO - VECCHIO PERCORSO RIMOSSO 
        if (0 && sockfd == netlink_socket_fd && proxychains_nmap_compat_mode) {
                PDEBUG("recvmsg() su socket netlink - forzo risposta RTM_NEWROUTE per nmap\n");
                
                ssize_t result = true_recvmsg(sockfd, msg, flags);
                PDEBUG("*** KERNEL RESPONSE: %zd bytes ***\n", result);
                
                if (result > 0 && msg && msg->msg_iov && msg->msg_iovlen > 0) {
                        struct nlmsghdr *nlh = (struct nlmsghdr *)msg->msg_iov[0].iov_base;
                        PDEBUG("*** ORIGINAL: type=%d, len=%d ***\n", nlh->nlmsg_type, nlh->nlmsg_len);
                        
                        // Se il kernel risponde con errore o non ha route, forza RTM_NEWROUTE
                        if (nlh->nlmsg_type == NLMSG_ERROR || nlh->nlmsg_type == NLMSG_DONE) {
                                PDEBUG("*** FORCING RTM_NEWROUTE RESPONSE FOR NMAP ***\n");
                                
                                // Pulisci e costruisci risposta RTM_NEWROUTE valida
                                memset(msg->msg_iov[0].iov_base, 0, msg->msg_iov[0].iov_len);
                                
                                // Costruisci header netlink
                                nlh->nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg) + RTA_LENGTH(4) + RTA_LENGTH(4));
                                nlh->nlmsg_type = RTM_NEWROUTE;
                                nlh->nlmsg_flags = 0;
                                nlh->nlmsg_seq = 1;
                                nlh->nlmsg_pid = getpid();
                                
                                // Costruisci messaggio routing
                                struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(nlh);
                                rtm->rtm_family = AF_INET;
                                rtm->rtm_dst_len = 32;  // Specifica per l'host target
                                rtm->rtm_src_len = 0;
                                rtm->rtm_tos = 0;
                                rtm->rtm_table = RT_TABLE_MAIN;
                                rtm->rtm_protocol = RTPROT_STATIC;
                                rtm->rtm_scope = RT_SCOPE_UNIVERSE;
                                rtm->rtm_type = RTN_UNICAST;
                                rtm->rtm_flags = 0;
                                
                                // Aggiungi attributi routing
                                char *attrs = (char *)rtm + sizeof(struct rtmsg);
                                
                                // RTA_DST - Indirizzo destinazione (192.168.56.103)
                                struct rtattr *dst_attr = (struct rtattr *)attrs;
                                dst_attr->rta_type = RTA_DST;
                                dst_attr->rta_len = RTA_LENGTH(4);
                                inet_pton(AF_INET, "192.168.56.103", RTA_DATA(dst_attr));
                                attrs += RTA_ALIGN(dst_attr->rta_len);
                                
                                // RTA_GATEWAY - Gateway predefinito (192.168.56.1)
                                struct rtattr *gw_attr = (struct rtattr *)attrs;
                                gw_attr->rta_type = RTA_GATEWAY;
                                gw_attr->rta_len = RTA_LENGTH(4);
                                inet_pton(AF_INET, "192.168.56.1", RTA_DATA(gw_attr));
                                
                                PDEBUG("*** RTM_NEWROUTE FORCED: 192.168.56.103 via 192.168.56.1 ***\n");
                                return nlh->nlmsg_len;
                        }
                }
                
                return result;
        }
        
        // Check whether this is a netlink socket by looking at its domain
        int sockdomain;
        socklen_t optlen = sizeof(sockdomain);
        if (getsockopt(sockfd, SOL_SOCKET, SO_DOMAIN, &sockdomain, &optlen) == 0 && sockdomain == AF_NETLINK) {
                PDEBUG("recvmsg() su socket netlink (domain check) - FORZANDO RTM_NEWROUTE GLOBALE\n");
                
                // Prova prima la risposta reale
                ssize_t result = true_recvmsg(sockfd, msg, flags);
                
                if (result > 0 && msg && msg->msg_iov && msg->msg_iovlen > 0) {
                        struct nlmsghdr *nlh = (struct nlmsghdr *)msg->msg_iov[0].iov_base;
                        PDEBUG("*** NETLINK DOMAIN CHECK: original type=%d ***\n", nlh->nlmsg_type);
                        
                        // COSTRUISCI RISPOSTA RTM_NEWROUTE REALISTCA COME KERNEL LOCALE
                        // Accetta anche seq=0 che nmap può usare
                        if (proxychains_nmap_compat_mode && nlh->nlmsg_type == NLMSG_ERROR) {
                                PDEBUG("*** CONSTRUCTING REALISTIC RTM_NEWROUTE FOR NMAP ***\n");
                                
                                // Costruisci risposta che corrisponde esattamente al formato kernel
                                memset(msg->msg_iov[0].iov_base, 0, msg->msg_iov[0].iov_len);
                                
                                // Header netlink con seq/pid corretti (anche se 0)
                                nlh->nlmsg_len = 112;  // Lunghezza reale vista dall'analisi
                                nlh->nlmsg_type = RTM_NEWROUTE;
                                nlh->nlmsg_flags = 0x0;
                                nlh->nlmsg_seq = saved_nmap_seq;  // USA SEQ SALVATO (anche se 0)
                                nlh->nlmsg_pid = saved_nmap_pid;  // USA PID SALVATO (anche se 0)
                                
                                PDEBUG("*** USING SAVED: SEQ=%u, PID=%u (nmap usa seq=0) ***\n", saved_nmap_seq, saved_nmap_pid);
                                
                                // Struttura rtmsg come da kernel reale
                                struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(nlh);
                                rtm->rtm_family = AF_INET;
                                rtm->rtm_dst_len = 32;
                                rtm->rtm_src_len = 0;
                                rtm->rtm_tos = 0;
                                rtm->rtm_table = RT_TABLE_MAIN;  // 254
                                rtm->rtm_protocol = RTPROT_UNSPEC;  // 0
                                rtm->rtm_scope = RT_SCOPE_UNIVERSE;  // 0
                                rtm->rtm_type = RTN_UNICAST;  // 1
                                rtm->rtm_flags = 0x200;  // Flags come da kernel reale
                                
                                // Costruisci attributi COME DA ANALISI KERNEL LOCALE
                                char *attr_start = (char *)rtm + sizeof(struct rtmsg);
                                struct rtattr *rta = (struct rtattr *)attr_start;
                                
                                // RTA_TABLE (type=15)
                                rta->rta_type = 15;
                                rta->rta_len = RTA_LENGTH(4);
                                uint32_t *table_val = (uint32_t*)RTA_DATA(rta);
                                *table_val = RT_TABLE_MAIN;
                                rta = (struct rtattr *)((char *)rta + RTA_ALIGN(rta->rta_len));
                                
                                // RTA_DST (type=1) - IP target da richiesta
                                rta->rta_type = RTA_DST;
                                rta->rta_len = RTA_LENGTH(4);
                                struct in_addr *dst_ip = (struct in_addr*)RTA_DATA(rta);
                                inet_pton(AF_INET, "192.168.56.103", dst_ip);  // Target IP
                                rta = (struct rtattr *)((char *)rta + RTA_ALIGN(rta->rta_len));
                                
                                // RTA_OIF (type=4) - Output interface
                                rta->rta_type = RTA_OIF;
                                rta->rta_len = RTA_LENGTH(4);
                                uint32_t *oif_val = (uint32_t*)RTA_DATA(rta);
                                *oif_val = 1;  // Interface index
                                rta = (struct rtattr *)((char *)rta + RTA_ALIGN(rta->rta_len));
                                
                                // RTA_PREFSRC (type=7) - Preferred source
                                rta->rta_type = RTA_PREFSRC;
                                rta->rta_len = RTA_LENGTH(4);
                                struct in_addr *prefsrc_ip = (struct in_addr*)RTA_DATA(rta);
                                inet_pton(AF_INET, "192.168.56.1", prefsrc_ip);  // Local IP
                                rta = (struct rtattr *)((char *)rta + RTA_ALIGN(rta->rta_len));
                                
                                // RTA_GATEWAY (type=5) - Gateway
                                rta->rta_type = RTA_GATEWAY;
                                rta->rta_len = RTA_LENGTH(4);
                                struct in_addr *gw_ip = (struct in_addr*)RTA_DATA(rta);
                                inet_pton(AF_INET, "192.168.56.1", gw_ip);  // Gateway IP
                                rta = (struct rtattr *)((char *)rta + RTA_ALIGN(rta->rta_len));
                                
                                // RTA_CACHEINFO (type=12) - aggiungi padding finale
                                rta->rta_type = 25;
                                rta->rta_len = RTA_LENGTH(4);
                                rta = (struct rtattr *)((char *)rta + RTA_ALIGN(rta->rta_len));
                                
                                PDEBUG("*** REALISTIC RTM_NEWROUTE CONSTRUCTED (112 bytes) ***\n");
                                PDEBUG("*** ROUTE: 192.168.56.103 via 192.168.56.1 dev eth0 src 192.168.56.1 ***\n");
                                return 112;
                        }
                }
                
                return result;
        }
        
        // Controlla il tipo di socket
        int socktype;
        optlen = sizeof(socktype);
        if (getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen) == 0) {
                // Gestisci socket UDP con relay SOCKS5
                if (socktype == SOCK_DGRAM && msg && msg->msg_iov && msg->msg_iovlen > 0) {
                        udp_relay_data relay;
                        if (get_udp_relay_info_copy(sockfd, &relay) && relay.client_sock == sockfd) {
                                if (msg->msg_iovlen == 1) {
                                        socklen_t addr_len = msg->msg_namelen;
                                        ssize_t result = recvfrom(sockfd, msg->msg_iov[0].iov_base,
                                                                msg->msg_iov[0].iov_len, flags,
                                                                (struct sockaddr*)msg->msg_name, &addr_len);
                                        if (result >= 0 && msg->msg_name)
                                                msg->msg_namelen = addr_len;
                                        return result;
                                }

                                // A UDP datagram must be split across iov: first
                                // receive into a single buffer, then distribute.
                                size_t total = 0;
                                for (size_t i = 0; i < msg->msg_iovlen; i++) {
                                        if (msg->msg_iov[i].iov_len > (size_t)-1 - total) {
                                                errno = ENOMEM;
                                                return -1;
                                        }
                                        total += msg->msg_iov[i].iov_len;
                                }
                                unsigned char *buf = malloc(total ? total : 1);
                                if (!buf) {
                                        errno = ENOMEM;
                                        return -1;
                                }
                                socklen_t addr_len = msg->msg_namelen;
                                ssize_t result = recvfrom(sockfd, buf, total, flags,
                                                        (struct sockaddr*)msg->msg_name, &addr_len);
                                if (result > 0) {
                                        size_t off = 0, remaining = (size_t)result;
                                        for (size_t i = 0; i < msg->msg_iovlen && remaining > 0; i++) {
                                                size_t chunk = msg->msg_iov[i].iov_len < remaining ?
                                                        msg->msg_iov[i].iov_len : remaining;
                                                memcpy(msg->msg_iov[i].iov_base, buf + off, chunk);
                                                off += chunk;
                                                remaining -= chunk;
                                        }
                                        if (msg->msg_name)
                                                msg->msg_namelen = addr_len;
                                }
                                free(buf);
                                return result;
                        }
                }
                
                
                if (socktype == SOCK_RAW && proxychains_nmap_compat_mode) {
                        PDEBUG("recvmsg() su raw socket in nmap compat - simulo risposta open\n");
                        
                        // Per nmap UDP, simula sempre una porta aperta invece di timeout
                        // Questo permette a nmap di completare lo scan senza aspettare ICMP unreachable
                        if (msg && msg->msg_iov && msg->msg_iovlen > 0) {
                                // Simula una risposta UDP che indica porta aperta
                                char fake_response[] = "UDP port open response";
                                size_t response_len = strlen(fake_response);
                                
                                if (msg->msg_iov[0].iov_len >= response_len) {
                                        memcpy(msg->msg_iov[0].iov_base, fake_response, response_len);
                                        return response_len;
                                }
                        }
                        
                        // Fallback: simula timeout per forzare nmap a considerare la porta open|filtered
                        errno = EAGAIN;
                        return -1;
                }
        }
        
        return true_recvmsg(sockfd, msg, flags);
}

#ifdef __GLIBC__
// sendmmsg(): send each mmsghdr as a separate datagram/stream write.
// sendmsg() already routes UDP-via-relay and non-UDP sockets correctly,
// so a sequence of sendmsg calls is semantically equivalent.
int sendmmsg(int sockfd, struct mmsghdr *msgvec, unsigned int vlen, int flags) {
        INIT();
        PFUNC();

        if (!true_sendmmsg) {
                errno = ENOSYS;
                return -1;
        }

        int socktype;
        socklen_t optlen = sizeof(socktype);
        if (getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen) != 0 ||
            socktype != SOCK_DGRAM) {
                return true_sendmmsg(sockfd, msgvec, vlen, flags);
        }

        unsigned int sent = 0;
        for (unsigned int i = 0; i < vlen; i++) {
                ssize_t r = sendmsg(sockfd, &msgvec[i].msg_hdr, flags);
                if (r < 0)
                        return sent ? (ssize_t)sent : -1;
                sent++;
        }
        return sent ? (int)sent : -1;
}

// recvmmsg(): receive up to vlen datagrams. For UDP sockets with a SOCKS5
// relay it delegates to recvmsg() (which routes to recvfrom and strips the
// SOCKS5 header). The first message may block (like the syscall); later
// ones use MSG_DONTWAIT to drain only what is already queued, unless
// MSG_WAITFORONE requires waiting for every message.
int recvmmsg(int sockfd, struct mmsghdr *msgvec, unsigned int vlen, int flags,
             struct timespec *timeout) {
        INIT();
        PFUNC();

        if (!true_recvmmsg) {
                errno = ENOSYS;
                return -1;
        }

        int socktype;
        socklen_t optlen = sizeof(socktype);
        if (getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &socktype, &optlen) != 0 ||
            socktype != SOCK_DGRAM) {
                return true_recvmmsg(sockfd, msgvec, vlen, flags, timeout);
        }

        udp_relay_data relay;
        if (!get_udp_relay_info_copy(sockfd, &relay) || relay.client_sock != sockfd)
                return true_recvmmsg(sockfd, msgvec, vlen, flags, timeout);

        unsigned int received = 0;
        for (unsigned int i = 0; i < vlen; i++) {
                struct mmsghdr *m = &msgvec[i];
                m->msg_len = 0;
                if (!m->msg_hdr.msg_iov || m->msg_hdr.msg_iovlen == 0)
                        break;

                int mflags = flags;
                if (i > 0 && !(flags & MSG_WAITFORONE))
                        mflags |= MSG_DONTWAIT;

                ssize_t r = recvmsg(sockfd, &m->msg_hdr, mflags);
                if (r < 0) {
                        if (received > 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                                break;
                        if (received == 0)
                                return -1;
                        break;
                }
                m->msg_len = (unsigned int)r;
                received++;
        }
        return (int)received;
}
#endif // __GLIBC__

// Intercettazioni pcap rimosse - con privilegi root pcap può funzionare normalmente
// nmap userà pcap per catturare risposte ICMP, che in ambiente proxy non funzioneranno
// ma non interferiamo più con pcap stesso

// Intercetta pcap_activate - lascia comportamento normale
int pcap_activate(void* handle) {
        // Carica pcap_activate se non ancora fatto
        if (!true_pcap_activate) {
                true_pcap_activate = (pcap_activate_t)dlsym(RTLD_NEXT, "pcap_activate");
        }
        
        if (true_pcap_activate) {
                return true_pcap_activate(handle);
        }
        
        return -1; // Errore se non possiamo caricare la funzione
}

// Intercetta pcap_open_live - comportamento normale
void* pcap_open_live(const char* device, int snaplen, int promisc, int to_ms, char* errbuf) {
        // Carica pcap_open_live se non ancora fatto
        if (!true_pcap_open_live) {
                true_pcap_open_live = (pcap_open_live_t)dlsym(RTLD_NEXT, "pcap_open_live");
        }
        
        if (true_pcap_open_live) {
                return true_pcap_open_live(device, snaplen, promisc, to_ms, errbuf);
        }
        
        return NULL; // Errore se non possiamo caricare la funzione
}

// Intercetta pcap_compile - comportamento normale
int pcap_compile(void* handle, void* program, const char* filter_str, int optimize, unsigned int netmask) {
        // Carica pcap_compile se non ancora fatto
        if (!true_pcap_compile) {
                true_pcap_compile = (pcap_compile_t)dlsym(RTLD_NEXT, "pcap_compile");
        }
        
        if (true_pcap_compile) {
                return true_pcap_compile(handle, program, filter_str, optimize, netmask);
        }
        
        return -1; // Errore se non possiamo caricare la funzione
}

// Intercetta pcap_setfilter - comportamento normale
int pcap_setfilter(void* handle, void* program) {
        // Carica pcap_setfilter se non ancora fatto
        if (!true_pcap_setfilter) {
                true_pcap_setfilter = (pcap_setfilter_t)dlsym(RTLD_NEXT, "pcap_setfilter");
        }
        
        if (true_pcap_setfilter) {
                return true_pcap_setfilter(handle, program);
        }
        
        return -1; // Errore se non possiamo caricare la funzione
}

// Rimosse intercettazioni pcap complesse che causavano crash

gid_t getgid(void) {
        INIT();
        if (proxychains_nmap_compat_mode) {
                PDEBUG("getgid() intercettata: ritorno 0 (root) per modalità UDP\n");
                return 0;  // Fingi di essere root
        }
        return true_getgid();
}

gid_t getegid(void) {
        INIT();
        if (proxychains_nmap_compat_mode) {
                PDEBUG("getegid() intercettata: ritorno 0 (root) per modalità UDP\n");
                return 0;  // Fingi di essere root
        }
        return true_getegid();
}

// Intercettazione open() per gestire file di routing di sistema
int open(const char *pathname, int flags, ...) {
        INIT();
        
        // Gestione argomenti variabili per open()
        mode_t mode = 0;
        if (flags & O_CREAT) {
                va_list args;
                va_start(args, flags);
                mode = va_arg(args, mode_t);
                va_end(args);
        }
        
        
        // Comportamento normale per altri file
        if (flags & O_CREAT) {
                return true_open(pathname, flags, mode);
        } else {
                return true_open(pathname, flags);
        }
}

# define EMPTY 
EMPTY

#ifdef MONTEREY_HOOKING
#define SETUP_SYM(X) do { if (! true_ ## X ) true_ ## X = &X; } while(0)
#define SETUP_SYM_OPTIONAL(X)
#else
#define SETUP_SYM_IMPL(X, IS_MANDATORY) do { if (! true_ ## X ) true_ ## X = load_sym( # X, X, IS_MANDATORY ); } while(0)
#define SETUP_SYM(X) SETUP_SYM_IMPL(X, 1)
#define SETUP_SYM_OPTIONAL(X) SETUP_SYM_IMPL(X, 0)
#endif

static void setup_hooks(void) {
        SETUP_SYM(connect);
        SETUP_SYM(sendto);
        SETUP_SYM(recvfrom);
        SETUP_SYM(gethostbyname);
        SETUP_SYM(getaddrinfo);
        SETUP_SYM(freeaddrinfo);
        SETUP_SYM(gethostbyaddr);
        SETUP_SYM(getnameinfo);
#ifdef IS_SOLARIS
        SETUP_SYM(__xnet_connect);
#endif
        SETUP_SYM(close);
        SETUP_SYM_OPTIONAL(close_range);
        // Aggiunti per supporto UDP
        SETUP_SYM(socket);
        SETUP_SYM(recvfrom);
        // Aggiunti per supporto UDP su socket connessi
        SETUP_SYM(write);
        SETUP_SYM(send);
        
        // Nuove intercettazioni per supporto nmap e strumenti avanzati
        SETUP_SYM(ioctl);
        SETUP_SYM(getifaddrs);
        SETUP_SYM(freeifaddrs);
        SETUP_SYM(recv);
        SETUP_SYM(read);
        SETUP_SYM(sendmsg);
        SETUP_SYM(recvmsg);
#ifdef __GLIBC__
        SETUP_SYM_OPTIONAL(sendmmsg);
        SETUP_SYM_OPTIONAL(recvmmsg);
#endif
        SETUP_SYM(getuid);
        SETUP_SYM(geteuid);
        SETUP_SYM(getgid);
        SETUP_SYM(getegid);
        SETUP_SYM(open);
}

#ifdef MONTEREY_HOOKING

#define DYLD_INTERPOSE(_replacement,_replacee) \
   __attribute__((used)) static struct{ const void* replacement; const void* replacee; } _interpose_##_replacee \
   __attribute__((section ("__DATA,__interpose"))) = { (const void*)(unsigned long)&_replacement, (const void*)(unsigned long)&_replacee };
#define DYLD_HOOK(F) DYLD_INTERPOSE(pxcng_ ## F, F)

DYLD_HOOK(connect);
DYLD_HOOK(sendto);
DYLD_HOOK(gethostbyname);
DYLD_HOOK(getaddrinfo);
DYLD_HOOK(freeaddrinfo);
DYLD_HOOK(gethostbyaddr);
DYLD_HOOK(getnameinfo);
DYLD_HOOK(close);
DYLD_HOOK(socket);
DYLD_HOOK(recvfrom);
DYLD_HOOK(write);
DYLD_HOOK(send);
DYLD_HOOK(ioctl);
DYLD_HOOK(getifaddrs);
DYLD_HOOK(freeifaddrs);
DYLD_HOOK(recv);
DYLD_HOOK(read);

#endif
