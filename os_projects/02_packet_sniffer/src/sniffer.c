/*
 * Network Packet Sniffer
 * Captures live traffic using raw sockets (no libpcap dependency).
 * Decodes: Ethernet → IP (IPv4/IPv6) → TCP/UDP/ICMP
 * Prints hex dump + ASCII for payloads.
 *
 * Build:  gcc -O2 -o sniffer src/sniffer.c
 * Run:    sudo ./sniffer [interface]   (default: any)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <ctype.h>

#define BUF_SIZE  65536
#define MAX_LINE   80

static int sock_fd = -1;
static long pkt_count = 0;

/* ─── Helpers ────────────────────────────────────────────────── */
static void print_mac(const uint8_t *m) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x",m[0],m[1],m[2],m[3],m[4],m[5]);
}

static void hex_dump(const uint8_t *buf, int len) {
    printf("  Payload (%d bytes):\n", len);
    for (int i = 0; i < len && i < 256; i += 16) {
        printf("    %04x  ", i);
        for (int j = 0; j < 16; j++) {
            if (i+j < len) printf("%02x ", buf[i+j]);
            else printf("   ");
            if (j == 7) printf(" ");
        }
        printf(" |");
        for (int j = 0; j < 16 && i+j < len; j++)
            printf("%c", isprint(buf[i+j]) ? buf[i+j] : '.');
        printf("|\n");
    }
    if (len > 256) printf("    ... (%d more bytes)\n", len - 256);
}

static const char *proto_name(int p) {
    switch(p) {
        case IPPROTO_TCP:  return "TCP";
        case IPPROTO_UDP:  return "UDP";
        case IPPROTO_ICMP: return "ICMP";
        case IPPROTO_ICMPV6: return "ICMPv6";
        default: return "OTHER";
    }
}

/* ─── Protocol parsers ───────────────────────────────────────── */
static void parse_tcp(const uint8_t *buf, int len) {
    if (len < (int)sizeof(struct tcphdr)) return;
    struct tcphdr *tcp = (struct tcphdr*)buf;
    int hlen = tcp->doff * 4;
    printf("  TCP  %5u → %-5u  seq=%010u ack=%010u  ",
           ntohs(tcp->source), ntohs(tcp->dest),
           ntohl(tcp->seq), ntohl(tcp->ack_seq));
    printf("[%s%s%s%s%s%s]\n",
           tcp->syn?"SYN ":"", tcp->ack?"ACK ":"",
           tcp->fin?"FIN ":"", tcp->rst?"RST ":"",
           tcp->psh?"PSH ":"", tcp->urg?"URG ":"");
    printf("  Win=%-6u  DataOff=%d\n", ntohs(tcp->window), hlen);
    int plen = len - hlen;
    if (plen > 0) hex_dump(buf + hlen, plen);
}

static void parse_udp(const uint8_t *buf, int len) {
    if (len < (int)sizeof(struct udphdr)) return;
    struct udphdr *udp = (struct udphdr*)buf;
    printf("  UDP  %5u → %-5u  len=%u\n",
           ntohs(udp->source), ntohs(udp->dest), ntohs(udp->len));
    int plen = ntohs(udp->len) - sizeof(struct udphdr);
    if (plen > 0) hex_dump(buf + sizeof(struct udphdr), plen);
}

static void parse_icmp(const uint8_t *buf, int len) {
    if (len < (int)sizeof(struct icmphdr)) return;
    struct icmphdr *icmp = (struct icmphdr*)buf;
    const char *type_str;
    switch(icmp->type) {
        case ICMP_ECHO:     type_str="EchoReq";  break;
        case ICMP_ECHOREPLY:type_str="EchoReply"; break;
        case ICMP_DEST_UNREACH: type_str="DestUnreach"; break;
        case ICMP_TIME_EXCEEDED: type_str="TimeExceeded"; break;
        default: type_str="Unknown"; break;
    }
    printf("  ICMP type=%d(%s) code=%d id=%u seq=%u\n",
           icmp->type, type_str, icmp->code,
           ntohs(icmp->un.echo.id), ntohs(icmp->un.echo.sequence));
}

static void parse_ipv4(const uint8_t *buf, int len) {
    if (len < (int)sizeof(struct iphdr)) return;
    struct iphdr *ip = (struct iphdr*)buf;
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->saddr, src, sizeof(src));
    inet_ntop(AF_INET, &ip->daddr, dst, sizeof(dst));
    printf("  IPv4 %s → %s  TTL=%d  Proto=%s(%d)  Len=%d\n",
           src, dst, ip->ttl, proto_name(ip->protocol),
           ip->protocol, ntohs(ip->tot_len));
    int hlen = ip->ihl * 4;
    const uint8_t *payload = buf + hlen;
    int plen = len - hlen;
    if (plen < 0) return;
    switch(ip->protocol) {
        case IPPROTO_TCP:  parse_tcp(payload,  plen); break;
        case IPPROTO_UDP:  parse_udp(payload,  plen); break;
        case IPPROTO_ICMP: parse_icmp(payload, plen); break;
        default: hex_dump(payload, plen > 64 ? 64 : plen); break;
    }
}

static void parse_ipv6(const uint8_t *buf, int len) {
    if (len < (int)sizeof(struct ip6_hdr)) return;
    struct ip6_hdr *ip6 = (struct ip6_hdr*)buf;
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &ip6->ip6_src, src, sizeof(src));
    inet_ntop(AF_INET6, &ip6->ip6_dst, dst, sizeof(dst));
    printf("  IPv6 %s\n       → %s  NxtHdr=%s(%d)  Len=%d\n",
           src, dst, proto_name(ip6->ip6_nxt),
           ip6->ip6_nxt, ntohs(ip6->ip6_plen));
    const uint8_t *payload = buf + sizeof(struct ip6_hdr);
    int plen = len - (int)sizeof(struct ip6_hdr);
    if (plen <= 0) return;
    switch(ip6->ip6_nxt) {
        case IPPROTO_TCP:    parse_tcp(payload,  plen); break;
        case IPPROTO_UDP:    parse_udp(payload,  plen); break;
        case IPPROTO_ICMPV6: parse_icmp(payload, plen); break;
        default: break;
    }
}

static void parse_ethernet(const uint8_t *buf, int len) {
    if (len < (int)sizeof(struct ethhdr)) return;
    struct ethhdr *eth = (struct ethhdr*)buf;
    uint16_t etype = ntohs(eth->h_proto);

    /* Timestamp */
    time_t t = time(NULL); char ts[32];
    strftime(ts, sizeof(ts), "%H:%M:%S", localtime(&t));

    printf("\n╔══ Packet #%ld  [%s]  len=%d ══\n", ++pkt_count, ts, len);
    printf("  Eth  ");
    print_mac(eth->h_source);
    printf(" → ");
    print_mac(eth->h_dest);
    printf("  Type=0x%04x\n", etype);

    const uint8_t *payload = buf + sizeof(struct ethhdr);
    int plen = len - (int)sizeof(struct ethhdr);

    switch(etype) {
        case ETH_P_IP:   parse_ipv4(payload, plen); break;
        case ETH_P_IPV6: parse_ipv6(payload, plen); break;
        case ETH_P_ARP:  printf("  ARP packet\n"); break;
        default:         printf("  Unknown EtherType 0x%04x\n", etype); break;
    }
}

static void sigint_handler(int sig) {
    (void)sig;
    printf("\n\nCaptured %ld packets. Exiting.\n", pkt_count);
    if (sock_fd >= 0) close(sock_fd);
    exit(0);
}

int main(int argc, char *argv[]) {
    printf("=== Network Packet Sniffer ===\n");
    printf("Raw socket, no libpcap required.\n");
    if (getuid() != 0) {
        fprintf(stderr, "Must run as root (raw sockets require CAP_NET_RAW).\n");
        return 1;
    }

    /* Create raw socket to capture ALL packets */
    sock_fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock_fd < 0) { perror("socket"); return 1; }

    /* Bind to specific interface if given */
    if (argc > 1) {
        struct ifreq ifr = {0};
        strncpy(ifr.ifr_name, argv[1], IFNAMSIZ-1);
        if (ioctl(sock_fd, SIOCGIFINDEX, &ifr) < 0) {
            perror("ioctl SIOCGIFINDEX"); return 1;
        }
        struct sockaddr_ll sll = {0};
        sll.sll_family   = AF_PACKET;
        sll.sll_ifindex  = ifr.ifr_ifindex;
        sll.sll_protocol = htons(ETH_P_ALL);
        if (bind(sock_fd, (struct sockaddr*)&sll, sizeof(sll)) < 0) {
            perror("bind"); return 1;
        }
        printf("Listening on interface: %s\n", argv[1]);
    } else {
        printf("Listening on all interfaces (use: sudo ./sniffer eth0)\n");
    }
    printf("Press Ctrl+C to stop.\n");
    signal(SIGINT, sigint_handler);

    uint8_t buf[BUF_SIZE];
    while (1) {
        ssize_t n = recvfrom(sock_fd, buf, BUF_SIZE, 0, NULL, NULL);
        if (n < 0) {
            if (errno == EINTR) break;
            perror("recvfrom");
            continue;
        }
        parse_ethernet(buf, (int)n);
        fflush(stdout);
    }
    close(sock_fd);
    return 0;
}
