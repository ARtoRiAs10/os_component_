// eBPF XDP Firewall Program
// Attach to a network interface at the eXpress Data Path hook.
// Drops packets based on rules: blocked IP list, blocked port list, rate-limit ICMP.
//
// Build:   clang -O2 -target bpf -D__TARGET_ARCH_x86 \
//            -I/usr/include/bpf -c src/firewall.bpf.c -o firewall.bpf.o
// Load:    sudo ip link set dev eth0 xdp obj firewall.bpf.o sec xdp_firewall

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/* ─── BPF Maps ───────────────────────────────────────────────── */

/* Blocked source IPs (key = IPv4 addr in network order) */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __type(key,   __u32);
    __type(value, __u8);
} blocked_ips SEC(".maps");

/* Blocked TCP/UDP destination ports */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key,   __u16);
    __type(value, __u8);
} blocked_ports SEC(".maps");

/* Per-CPU ICMP rate-limit counter */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key,   __u32);
    __type(value, __u64);
} icmp_counter SEC(".maps");

/* Stats: packets passed / dropped */
struct fw_stats {
    __u64 passed;
    __u64 dropped;
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key,   __u32);
    __type(value, struct fw_stats);
} fw_stats_map SEC(".maps");

/* ─── Helper macros ──────────────────────────────────────────── */
#define ICMP_RATE_LIMIT  100   /* max ICMP packets per interval */

static __always_inline void update_stats(struct xdp_md *ctx, int dropped) {
    __u32 key = 0;
    struct fw_stats *s = bpf_map_lookup_elem(&fw_stats_map, &key);
    if (s) {
        if (dropped) s->dropped++;
        else         s->passed++;
    }
}

/* ─── Main XDP Program ───────────────────────────────────────── */
SEC("xdp_firewall")
int xdp_firewall_prog(struct xdp_md *ctx) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    /* ── Ethernet ── */
    struct ethhdr *eth = data;
    if ((void*)(eth + 1) > data_end) goto pass;
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP) goto pass;

    /* ── IPv4 ── */
    struct iphdr *ip = (struct iphdr*)(eth + 1);
    if ((void*)(ip + 1) > data_end) goto pass;

    /* Rule 1: blocked source IP */
    __u8 *blocked = bpf_map_lookup_elem(&blocked_ips, &ip->saddr);
    if (blocked && *blocked) {
        bpf_printk("FW DROP: blocked src IP %pI4\n", &ip->saddr);
        goto drop;
    }

    /* Rule 2: ICMP rate limit */
    if (ip->protocol == IPPROTO_ICMP) {
        __u32 key = 0;
        __u64 *cnt = bpf_map_lookup_elem(&icmp_counter, &key);
        if (cnt) {
            (*cnt)++;
            if (*cnt > ICMP_RATE_LIMIT) {
                bpf_printk("FW DROP: ICMP rate exceeded (%llu)\n", *cnt);
                goto drop;
            }
        }
        goto pass;
    }

    /* Rule 3: blocked TCP/UDP port */
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (struct tcphdr*)((void*)ip + (ip->ihl * 4));
        if ((void*)(tcp + 1) > data_end) goto pass;
        __u16 dport = tcp->dest;   /* network byte order */
        __u8 *pb = bpf_map_lookup_elem(&blocked_ports, &dport);
        if (pb && *pb) {
            bpf_printk("FW DROP: blocked TCP port %u\n", bpf_ntohs(dport));
            goto drop;
        }
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (struct udphdr*)((void*)ip + (ip->ihl * 4));
        if ((void*)(udp + 1) > data_end) goto pass;
        __u16 dport = udp->dest;
        __u8 *pb = bpf_map_lookup_elem(&blocked_ports, &dport);
        if (pb && *pb) {
            bpf_printk("FW DROP: blocked UDP port %u\n", bpf_ntohs(dport));
            goto drop;
        }
    }

pass:
    update_stats(ctx, 0);
    return XDP_PASS;

drop:
    update_stats(ctx, 1);
    return XDP_DROP;
}

char _license[] SEC("license") = "GPL";
