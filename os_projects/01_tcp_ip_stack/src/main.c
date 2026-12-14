/*
 * Userspace TCP/IP Stack
 * Uses Linux TUN/TAP virtual network interface to process raw Ethernet frames.
 * Implements: ARP, IPv4, ICMP (ping), TCP (3-way handshake, data transfer, teardown)
 *
 * Build:  gcc -o tcpip_stack src/main.c -lpthread
 * Run:    sudo ./tcpip_stack
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <fcntl.h>
#include <pthread.h>

/* TUN/TAP interface */
#ifdef __linux__
#include <linux/if_tun.h>
#endif

/* ─── Constants ─────────────────────────────────────────────── */
#define ETH_ALEN      6
#define ETH_TYPE_ARP  0x0806
#define ETH_TYPE_IP   0x0800
#define IP_PROTO_ICMP 1
#define IP_PROTO_TCP  6
#define ARP_REQUEST   1
#define ARP_REPLY     2
#define ICMP_ECHO_REQ 8
#define ICMP_ECHO_REP 0
#define BUF_SIZE      65536

/* Our stack's IP + MAC */
static uint8_t  OUR_MAC[ETH_ALEN] = {0x02,0x00,0xDE,0xAD,0xBE,0xEF};
static uint32_t OUR_IP;   /* set from CLI or default 10.0.0.2 */

/* ─── Packet Structures ──────────────────────────────────────── */
#pragma pack(push,1)
typedef struct {
    uint8_t  dst[ETH_ALEN];
    uint8_t  src[ETH_ALEN];
    uint16_t type;
} EthHdr;

typedef struct {
    uint16_t htype, ptype;
    uint8_t  hlen, plen;
    uint16_t oper;
    uint8_t  sha[ETH_ALEN];
    uint32_t spa;
    uint8_t  tha[ETH_ALEN];
    uint32_t tpa;
} ArpHdr;

typedef struct {
    uint8_t  vihl, tos;
    uint16_t tot_len, id, frag_off;
    uint8_t  ttl, protocol;
    uint16_t check;
    uint32_t saddr, daddr;
} IpHdr;

typedef struct {
    uint8_t  type, code;
    uint16_t check, id, seq;
} IcmpHdr;

typedef struct {
    uint16_t sport, dport;
    uint32_t seq, ack_seq;
    uint8_t  doff_res, flags;
    uint16_t window, check, urg;
} TcpHdr;
#pragma pack(pop)

/* TCP flags */
#define TCP_FIN  0x01
#define TCP_SYN  0x02
#define TCP_RST  0x04
#define TCP_ACK  0x10

/* Simple ARP cache: one entry */
static uint8_t  arp_mac[ETH_ALEN];
static uint32_t arp_ip;

/* ─── Utilities ──────────────────────────────────────────────── */
static uint16_t checksum(const void *buf, size_t len) {
    const uint16_t *p = buf;
    uint32_t sum = 0;
    for (; len > 1; len -= 2) sum += *p++;
    if (len) sum += *(uint8_t*)p;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return ~sum;
}

static uint16_t tcp_checksum(IpHdr *ip, TcpHdr *tcp, uint16_t tcp_len) {
    /* pseudo-header */
    struct { uint32_t s,d; uint8_t z,p; uint16_t l; } ph;
    ph.s = ip->saddr; ph.d = ip->daddr;
    ph.z = 0; ph.p = IP_PROTO_TCP;
    ph.l = htons(tcp_len);
    uint8_t buf[sizeof(ph) + tcp_len];
    memcpy(buf, &ph, sizeof(ph));
    memcpy(buf + sizeof(ph), tcp, tcp_len);
    return checksum(buf, sizeof(buf));
}

static int tun_open(const char *name) {
#ifdef __linux__
    struct ifreq ifr = {0};
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) { perror("open /dev/net/tun"); return -1; }
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    strncpy(ifr.ifr_name, name, IFNAMSIZ-1);
    if (ioctl(fd, TUNSETIFF, &ifr) < 0) { perror("TUNSETIFF"); close(fd); return -1; }
    return fd;
#else
    fprintf(stderr, "TUN not supported on this platform\n");
    return -1;
#endif
}

static void print_ip(uint32_t ip) {
    printf("%d.%d.%d.%d", (ip>>24)&0xFF,(ip>>16)&0xFF,(ip>>8)&0xFF,ip&0xFF);
}

/* ─── Protocol Handlers ──────────────────────────────────────── */
static void send_arp_reply(int fd, uint8_t *src_mac, uint32_t src_ip, uint32_t dst_ip) {
    uint8_t pkt[sizeof(EthHdr)+sizeof(ArpHdr)];
    EthHdr *eth = (EthHdr*)pkt;
    ArpHdr *arp = (ArpHdr*)(pkt+sizeof(EthHdr));

    memcpy(eth->dst, src_mac, ETH_ALEN);
    memcpy(eth->src, OUR_MAC, ETH_ALEN);
    eth->type = htons(ETH_TYPE_ARP);

    arp->htype = htons(1); arp->ptype = htons(ETH_TYPE_IP);
    arp->hlen  = ETH_ALEN; arp->plen  = 4;
    arp->oper  = htons(ARP_REPLY);
    memcpy(arp->sha, OUR_MAC, ETH_ALEN);
    arp->spa = htonl(dst_ip);            /* our IP */
    memcpy(arp->tha, src_mac, ETH_ALEN);
    arp->tpa = htonl(src_ip);

    if (write(fd, pkt, sizeof(pkt)) < 0) perror("write arp reply");
    printf("[ARP] Sent reply: IP "); print_ip(dst_ip); printf(" is at MAC");
    for(int i=0;i<ETH_ALEN;i++) printf(":%02x",OUR_MAC[i]);
    printf("\n");
}

static void handle_arp(int fd, ArpHdr *arp) {
    uint32_t spa = ntohl(arp->spa);
    uint32_t tpa = ntohl(arp->tpa);
    /* cache sender */
    arp_ip = spa;
    memcpy(arp_mac, arp->sha, ETH_ALEN);

    printf("[ARP] Request: who has "); print_ip(tpa);
    printf("? Tell "); print_ip(spa); printf("\n");

    if (tpa == OUR_IP)
        send_arp_reply(fd, arp->sha, spa, tpa);
}

static void send_icmp_reply(int fd, IpHdr *req_ip, IcmpHdr *req_icmp, uint8_t *payload, int plen) {
    int total = sizeof(EthHdr)+sizeof(IpHdr)+sizeof(IcmpHdr)+plen;
    uint8_t pkt[total]; memset(pkt,0,total);
    EthHdr  *eth  = (EthHdr*)pkt;
    IpHdr   *ip   = (IpHdr*)(pkt+sizeof(EthHdr));
    IcmpHdr *icmp = (IcmpHdr*)(pkt+sizeof(EthHdr)+sizeof(IpHdr));

    /* Ethernet */
    memcpy(eth->dst, arp_mac, ETH_ALEN);
    memcpy(eth->src, OUR_MAC, ETH_ALEN);
    eth->type = htons(ETH_TYPE_IP);

    /* IP */
    ip->vihl     = 0x45; ip->tos = 0;
    ip->tot_len  = htons(sizeof(IpHdr)+sizeof(IcmpHdr)+plen);
    ip->id       = 0; ip->frag_off = 0;
    ip->ttl      = 64; ip->protocol = IP_PROTO_ICMP;
    ip->saddr    = htonl(OUR_IP);
    ip->daddr    = req_ip->saddr;
    ip->check    = checksum(ip, sizeof(IpHdr));

    /* ICMP */
    icmp->type  = ICMP_ECHO_REP; icmp->code = 0;
    icmp->id    = req_icmp->id; icmp->seq   = req_icmp->seq;
    memcpy(icmp+1, payload, plen);
    icmp->check = checksum(icmp, sizeof(IcmpHdr)+plen);

    if (write(fd, pkt, total) < 0) perror("write packet");
    printf("[ICMP] Echo reply → "); print_ip(ntohl(req_ip->saddr)); printf("\n");
}

static void handle_icmp(int fd, IpHdr *ip, IcmpHdr *icmp) {
    int ip_hlen  = (ip->vihl & 0xF)*4;
    int ip_tlen  = ntohs(ip->tot_len);
    int icmp_len = ip_tlen - ip_hlen;
    int plen     = icmp_len - sizeof(IcmpHdr);
    uint8_t *payload = (uint8_t*)(icmp+1);

    printf("[ICMP] Received type=%d from ", icmp->type); print_ip(ntohl(ip->saddr)); printf("\n");

    if (icmp->type == ICMP_ECHO_REQ)
        send_icmp_reply(fd, ip, icmp, payload, plen > 0 ? plen : 0);
}

/* Minimal TCP: SYN → SYN-ACK, then ACK data, then FIN */
static uint32_t tcp_seq = 0x12345678;

static void send_tcp(int fd, uint32_t dst_ip, uint16_t sport, uint16_t dport,
                     uint32_t seq, uint32_t ack, uint8_t flags,
                     const uint8_t *data, int dlen) {
    int hlen  = sizeof(IpHdr)+sizeof(TcpHdr);
    int total = sizeof(EthHdr)+hlen+dlen;
    uint8_t pkt[total]; memset(pkt,0,total);
    EthHdr *eth = (EthHdr*)pkt;
    IpHdr  *ip  = (IpHdr*)(pkt+sizeof(EthHdr));
    TcpHdr *tcp = (TcpHdr*)(pkt+sizeof(EthHdr)+sizeof(IpHdr));

    memcpy(eth->dst, arp_mac, ETH_ALEN);
    memcpy(eth->src, OUR_MAC, ETH_ALEN);
    eth->type = htons(ETH_TYPE_IP);

    ip->vihl=0x45; ip->tot_len=htons(hlen-sizeof(EthHdr)+sizeof(EthHdr)+dlen);
    /* fix: ip tot_len = sizeof(IpHdr)+sizeof(TcpHdr)+dlen */
    ip->tot_len  = htons(sizeof(IpHdr)+sizeof(TcpHdr)+dlen);
    ip->ttl=64; ip->protocol=IP_PROTO_TCP;
    ip->saddr=htonl(OUR_IP); ip->daddr=htonl(dst_ip);
    ip->check=checksum(ip,sizeof(IpHdr));

    tcp->sport=htons(sport); tcp->dport=htons(dport);
    tcp->seq=htonl(seq); tcp->ack_seq=htonl(ack);
    tcp->doff_res=(5<<4); tcp->flags=flags;
    tcp->window=htons(65535);
    if (data && dlen) memcpy(tcp+1, data, dlen);
    tcp->check=tcp_checksum(ip,tcp,sizeof(TcpHdr)+dlen);

    if (write(fd, pkt, total) < 0) perror("write packet");
}

static void handle_tcp(int fd, IpHdr *ip, TcpHdr *tcp) {
    uint32_t src_ip  = ntohl(ip->saddr);
    uint16_t sport   = ntohs(tcp->sport);
    uint16_t dport   = ntohs(tcp->dport);
    uint32_t seq_in  = ntohl(tcp->seq);
    uint8_t  flags   = tcp->flags;

    printf("[TCP] %d→%d flags=0x%02x seq=%u ack=%u\n",
           sport, dport, flags, seq_in, ntohl(tcp->ack_seq));

    if (flags & TCP_SYN && !(flags & TCP_ACK)) {
        /* SYN: send SYN-ACK */
        printf("[TCP] SYN received – sending SYN-ACK\n");
        send_tcp(fd, src_ip, dport, sport,
                 tcp_seq, seq_in+1, TCP_SYN|TCP_ACK, NULL, 0);
        tcp_seq++;
    } else if (flags & TCP_ACK && !(flags & TCP_SYN) && !(flags & TCP_FIN)) {
        /* Data or plain ACK */
        int ip_hlen  = (ip->vihl&0xF)*4;
        int tcp_hlen = ((tcp->doff_res>>4)&0xF)*4;
        int ip_tlen  = ntohs(ip->tot_len);
        int dlen     = ip_tlen - ip_hlen - tcp_hlen;
        if (dlen > 0) {
            uint8_t *data = (uint8_t*)tcp + tcp_hlen;
            printf("[TCP] Data (%d bytes): %.*s\n", dlen, dlen, data);
            /* Echo back HTTP 200 */
            const char *resp =
                "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
            send_tcp(fd, src_ip, dport, sport,
                     tcp_seq, seq_in+(uint32_t)dlen, TCP_ACK,
                     (uint8_t*)resp, strlen(resp));
            tcp_seq += strlen(resp);
            /* FIN-ACK */
            send_tcp(fd, src_ip, dport, sport,
                     tcp_seq, seq_in+(uint32_t)dlen, TCP_FIN|TCP_ACK, NULL, 0);
            tcp_seq++;
        }
    } else if (flags & TCP_FIN) {
        printf("[TCP] FIN received – sending FIN-ACK\n");
        send_tcp(fd, src_ip, dport, sport,
                 tcp_seq, seq_in+1, TCP_FIN|TCP_ACK, NULL, 0);
        tcp_seq++;
    }
}

static void handle_ip(int fd, IpHdr *ip) {
    int ip_hlen = (ip->vihl & 0xF)*4;
    if (ntohl(ip->daddr) != OUR_IP) return;

    /* Verify checksum */
    uint16_t orig = ip->check; ip->check = 0;
    if (checksum(ip, ip_hlen) != orig) {
        printf("[IP] Bad checksum, dropping\n");
        ip->check = orig; return;
    }
    ip->check = orig;

    if (ip->protocol == IP_PROTO_ICMP)
        handle_icmp(fd, ip, (IcmpHdr*)((uint8_t*)ip + ip_hlen));
    else if (ip->protocol == IP_PROTO_TCP)
        handle_tcp(fd, ip, (TcpHdr*)((uint8_t*)ip + ip_hlen));
}

/* ─── Main Loop ──────────────────────────────────────────────── */
int main(int argc, char *argv[]) {
    const char *ip_str = (argc > 1) ? argv[1] : "10.0.0.2";
    struct in_addr ia;
    inet_pton(AF_INET, ip_str, &ia);
    OUR_IP = ntohl(ia.s_addr);

    printf("=== Userspace TCP/IP Stack ===\n");
    printf("IP: %s | MAC: ", ip_str);
    for(int i=0;i<ETH_ALEN;i++) printf("%s%02x",i?":":"",OUR_MAC[i]);
    printf("\n\nOpening TUN interface tun0 ...\n");

    int fd = tun_open("tun0");
    if (fd < 0) {
        fprintf(stderr,
            "Could not open TUN. Try:\n"
            "  sudo ip tuntap add mode tun tun0\n"
            "  sudo ip addr add 10.0.0.1/24 dev tun0\n"
            "  sudo ip link set tun0 up\n"
            "Then re-run as root.\n");
        return 1;
    }
    printf("TUN interface open. Waiting for packets...\n\n");

    uint8_t buf[BUF_SIZE];
    ssize_t n;
    while ((n = read(fd, buf, BUF_SIZE)) > 0) {
        if ((size_t)n < sizeof(EthHdr)) continue;
        EthHdr *eth = (EthHdr*)buf;
        uint16_t etype = ntohs(eth->type);
        if      (etype == ETH_TYPE_ARP)
            handle_arp(fd, (ArpHdr*)(buf+sizeof(EthHdr)));
        else if (etype == ETH_TYPE_IP  && n >= (ssize_t)(sizeof(EthHdr)+sizeof(IpHdr)))
            handle_ip (fd, (IpHdr*)(buf+sizeof(EthHdr)));
    }
    close(fd);
    return 0;
}
