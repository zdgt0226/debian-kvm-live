// SPDX-License-Identifier: GPL-2.0
/*
 * Debian KVM Live Appliance v4 — Lightweight Kernel eBPF TPROXY Fast-Path for sing-box
 *
 * Attaches to TC ingress on LAN / transit interfaces and assigns proxied TCP/UDP packets
 * directly to sing-box's native IP_TRANSPARENT listening socket via `bpf_sk_assign()`,
 * eliminating nftables mangle/TPROXY rules, conntrack overhead, and userspace proxies.
 *
 * Key design features:
 *   - Supports both TCP and UDP transparently (full sing-box protocol support).
 *   - Uses a BPF_MAP_TYPE_LPM_TRIE (`cidr_lpm`) so custom user FakeIP CIDRs (even if
 *     configured inside RFC1918/CGNAT such as 10.128.0.0/16 or 172.20.0.0/16) take
 *     strict longest-prefix priority (ACTION_FORCE_PROXY = 2) over bypass CIDRs (= 1).
 *   - Preserves WireGuard FwMark (0xca6c), optional sing-box default_mark, host /32 IPs,
 *     and management ports (22, 179, 8080).
 *   - Records per-CPU redirected packet & byte counters in `stats_map`.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define ACTION_NONE        0
#define ACTION_BYPASS      1
#define ACTION_FORCE_PROXY 2

#define ETH_P_8021Q_BE     bpf_htons(0x8100)
#define ETH_P_8021AD_BE    bpf_htons(0x88A8)
#define ETH_P_IP_BE        bpf_htons(0x0800)

struct vlan_hdr_min {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

struct sb_ebpf_cfg {
    __u32 tproxy_mark;          /* fwmark for local policy routing table 100 (default 1) */
    __u32 wg_bypass_mark;       /* WireGuard bypass mark (default 0xca6c) */
    __u32 default_bypass_mark;  /* Optional sing-box outbound default_mark (0 = unused) */
    __be32 listen_ip;           /* Listener IPv4 in network byte order (127.0.0.1) */
    __be16 tproxy_port_be;      /* sing-box TPROXY port in network byte order (htons(7893)) */
    __u16 flags;                /* Reserved */
};

struct lpm_v4_key {
    __u32 prefixlen;
    __be32 addr;
};

struct sb_ebpf_stats {
    __u64 packets;
    __u64 bytes;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct sb_ebpf_cfg);
} cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 512);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_v4_key);
    __type(value, __u8);
} cidr_lpm SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct sb_ebpf_stats);
} stats_map SEC(".maps");

static __always_inline int is_mgmt_tcp_port(__be16 dport) {
    return dport == bpf_htons(22) || dport == bpf_htons(179) || dport == bpf_htons(8080);
}

SEC("tc")
int tc_tproxy_ingress(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    __be16 proto = eth->h_proto;
    __u32 l3_off = sizeof(*eth);

    /* Unwrap single 802.1Q / 802.1AD VLAN tag if present */
    if (proto == ETH_P_8021Q_BE || proto == ETH_P_8021AD_BE) {
        struct vlan_hdr_min *vh = data + l3_off;
        if ((void *)(vh + 1) > data_end)
            return TC_ACT_OK;
        proto = vh->h_vlan_encapsulated_proto;
        l3_off += sizeof(*vh);
    }

    if (proto != ETH_P_IP_BE)
        return TC_ACT_OK;

    struct iphdr *iph = data + l3_off;
    if ((void *)(iph + 1) > data_end)
        return TC_ACT_OK;

    if (iph->version != 4 || iph->ihl < 5)
        return TC_ACT_OK;

    /* Skip non-initial IP fragments */
    if (iph->frag_off & bpf_htons(0x1FFF))
        return TC_ACT_OK;

    __u8 l4_proto = iph->protocol;
    if (l4_proto != IPPROTO_TCP && l4_proto != IPPROTO_UDP)
        return TC_ACT_OK;

    __u32 ihl = (__u32)iph->ihl * 4;
    void *l4 = (void *)iph + ihl;
    if (l4 + 4 > data_end)
        return TC_ACT_OK;

    __be16 sport = *(__be16 *)l4;
    __be16 dport = *(__be16 *)(l4 + 2);
    int is_tcp_syn = 0;
    if (l4_proto == IPPROTO_TCP) {
        struct tcphdr *tcph = l4;
        if ((void *)(tcph + 1) > data_end)
            return TC_ACT_OK;
        is_tcp_syn = (tcph->syn && !tcph->ack);
    }

    __u32 zero = 0;
    struct sb_ebpf_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
    if (!cfg || cfg->tproxy_port_be == 0)
        return TC_ACT_OK;

    /* Bypass marked management/tunnel packets */
    if (cfg->wg_bypass_mark && skb->mark == cfg->wg_bypass_mark)
        return TC_ACT_OK;
    if (cfg->default_bypass_mark && skb->mark == cfg->default_bypass_mark)
        return TC_ACT_OK;

    /* Always preserve SSH (22), BIRD eBGP (179), WebUI (8080) */
    if (l4_proto == IPPROTO_TCP && is_mgmt_tcp_port(dport))
        return TC_ACT_OK;

    /* LPM Trie check:
     *   ACTION_BYPASS (1): RFC1918, loopback, CGNAT, link-local, multicast, host /32s
     *   ACTION_FORCE_PROXY (2): User's custom FakeIP CIDR (overrides bypass via LPM!)
     */
    struct lpm_v4_key lpm_key = {
        .prefixlen = 32,
        .addr = iph->daddr,
    };
    __u8 *act = bpf_map_lookup_elem(&cidr_lpm, &lpm_key);
    if (act && *act == ACTION_BYPASS)
        return TC_ACT_OK;

    /* 1. Try existing established transparent socket by original 4-tuple */
    struct bpf_sock_tuple orig_tuple = {};
    orig_tuple.ipv4.saddr = iph->saddr;
    orig_tuple.ipv4.daddr = iph->daddr;
    orig_tuple.ipv4.sport = sport;
    orig_tuple.ipv4.dport = dport;

    struct bpf_sock *sk = NULL;
    int saw_tproxy_reqsk = 0;
    if (l4_proto == IPPROTO_TCP) {
        sk = bpf_sk_lookup_tcp(skb, &orig_tuple, sizeof(orig_tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
        /* Never assign a local wildcard 0.0.0.0:<dport> listener on orig_tuple (e.g. :53, :1080, :8388).
         * bpf_sk_lookup_tcp() also promotes TCP_NEW_SYN_RECV request_sock to its TCP_LISTEN parent:
         * only when !is_tcp_syn and sk->src_port matches tproxy_port do we mark skb for local delivery
         * so __inet_lookup_skb() finds the request_sock and completes the 3-way handshake.
         */
        if (sk && sk->state == BPF_TCP_LISTEN) {
            if (!is_tcp_syn && sk->src_port == (__u32)bpf_ntohs(cfg->tproxy_port_be)) {
                saw_tproxy_reqsk = 1;
            }
            bpf_sk_release(sk);
            sk = NULL;
        }
    } else {
        sk = bpf_sk_lookup_udp(skb, &orig_tuple, sizeof(orig_tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
        if (sk && sk->state != BPF_TCP_ESTABLISHED) {
            bpf_sk_release(sk);
            sk = NULL;
        }
    }

    /* 2. If no established transparent socket:
     *    - For TCP non-SYN: ONLY mark & count packets belonging to an active TPROXY request_sock
     *      (saw_tproxy_reqsk); let unrelated/pre-existing/asymmetric non-SYN flows pass untouched.
     *    - For TCP SYN and UDP: assign sing-box's IP_TRANSPARENT listening socket.
     */
    if (!sk) {
        if (l4_proto == IPPROTO_TCP && !is_tcp_syn) {
            if (!saw_tproxy_reqsk)
                return TC_ACT_OK;
            skb->mark = cfg->tproxy_mark ? cfg->tproxy_mark : 1;
            struct sb_ebpf_stats *st = bpf_map_lookup_elem(&stats_map, &zero);
            if (st) {
                st->packets += 1;
                st->bytes += skb->len;
            }
            return TC_ACT_OK;
        }

        struct bpf_sock_tuple proxy_tuple = {};
        proxy_tuple.ipv4.saddr = iph->saddr;
        proxy_tuple.ipv4.daddr = cfg->listen_ip ? cfg->listen_ip : bpf_htonl(0x7F000001);
        proxy_tuple.ipv4.sport = sport;
        proxy_tuple.ipv4.dport = cfg->tproxy_port_be;

        if (l4_proto == IPPROTO_TCP) {
            sk = bpf_sk_lookup_tcp(skb, &proxy_tuple, sizeof(proxy_tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
        } else {
            sk = bpf_sk_lookup_udp(skb, &proxy_tuple, sizeof(proxy_tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
        }
    }

    if (!sk)
        return TC_ACT_OK;

    /* Do not assign non-transparent sockets if an accidental match occurs */
    long ret = bpf_sk_assign(skb, sk, 0);
    bpf_sk_release(sk);
    if (ret != 0)
        return TC_ACT_OK;

    skb->mark = cfg->tproxy_mark ? cfg->tproxy_mark : 1;

    struct sb_ebpf_stats *st = bpf_map_lookup_elem(&stats_map, &zero);
    if (st) {
        st->packets += 1;
        st->bytes += skb->len;
    }

    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
