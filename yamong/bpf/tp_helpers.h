#ifndef TP_HELPERS_H
#define TP_HELPERS_H

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "tp_struct.h"

// 매크로 정의 (ETH_P_IP, ETH_P_IPV6 직접 정의)
#ifndef ETH_P_IP
#define ETH_P_IP 0x0800
#endif

#ifndef ETH_P_IPV6
#define ETH_P_IPV6 0x86DD
#endif

#ifndef AF_INET
#define AF_INET 2
#endif

#ifndef AF_INET6
#define AF_INET6 10
#endif

#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6 58
#endif

#ifndef TC_ACT_OK
#define TC_ACT_OK 0
#endif

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct policy_key);
    __type(value, struct policy_value);
} syscall_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct policy_key);
    __type(value, struct network_policy_value);
} network_map SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} rb SEC(".maps");


__u64 count = 0;

static __always_inline struct current_task init_context(__s32 syscall_nr, struct task_struct *cur_task) {
    struct current_task ct = {0};

    ct.timestamp = bpf_ktime_get_ns();

    if (cur_task == NULL) {
        bpf_printk("failed to get cur task\n");
        return ct;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();
    
    ct.syscall_nr = syscall_nr;
    ct.cgroup_id = bpf_get_current_cgroup_id();
    ct.pid_ns_id = BPF_CORE_READ(cur_task, nsproxy, pid_ns_for_children, ns.inum);
    ct.mnt_ns_id = BPF_CORE_READ(cur_task, nsproxy, mnt_ns, ns.inum);
    ct.ppid = BPF_CORE_READ(cur_task, real_parent, tgid);
    ct.pid = pid_tgid >> 32;
    ct.tid = (__u32)pid_tgid;
    ct.uid = uid_gid;
    ct.gid = uid_gid >> 32;
    bpf_get_current_comm(&ct.comm, sizeof(ct.comm));

    return ct;
}


static __always_inline int should_monitor(struct task_struct *task, enum POLICY_TYPE type) {
    struct policy_key key = {};
    
    key.pid_ns_id = BPF_CORE_READ(task, nsproxy, pid_ns_for_children, ns.inum);
    key.mnt_ns_id = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
    
    switch (type) {
        case POLICY_TP: {
            struct policy_value *value = bpf_map_lookup_elem(&syscall_map, &key);
            if (!value) return 0;
            break;
        }
        case POLICY_NETWORK: {
            struct network_policy_value *value = bpf_map_lookup_elem(&network_map, &key);
            if (!value) return 0;
            break;
        }
    }

    return 1;
}

static __always_inline struct event_t *ring_buffer(struct current_task ct) {
    struct event_t *e;
    e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) {
        return NULL;
    } else {
        count ++;
        e->task = ct;
        e->task.count = count;
    }
    return e;
}



static inline int process_packet(struct __sk_buff *skb) {
    if (!skb) {
        bpf_printk("network_bpf: skb is NULL");
        return TC_ACT_OK;
    }

    // 패킷 방향 판별 (Ingress or Egress)
    int ifindex = skb->ifindex;
    bool is_outbound = (skb->ingress_ifindex == 0);  // ✅ 정확한 Outbound 판별
    bpf_printk("network_bpf: Processing packet, ifindex=%d, is_outgoing=%d", ifindex, is_outbound);

    __u16 eth_protocol = skb->protocol;  // ✅ 네트워크 바이트 오더 유지
    __u8 protocol = 0;
    __u32 src_ip = 0, dst_ip = 0;
    __u16 src_port = 0, dst_port = 0;
    __u16 l4_offset = 0;
    
    struct ethhdr eth;
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) != 0) {
        bpf_printk("network_bpf: Failed to read Ethernet header");
        return TC_ACT_OK;
    }

    bpf_printk("network_bpf: Ethernet header read successfully, ethertype=0x%x", eth_protocol);

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct current_task ct = init_context(0, task);
    struct event_t *e = ring_buffer(ct);
    if (!e) {
        bpf_printk("network_bpf: Failed to reserve space in ring buffer");
        return TC_ACT_OK;
    }

    e->is_network_event = true;
    e->is_outgoing = is_outbound ? 1 : 0;

    // MAC 주소 저장
    __builtin_memcpy(e->mac_src, eth.h_source, sizeof(e->mac_src));
    __builtin_memcpy(e->mac_dst, eth.h_dest, sizeof(e->mac_dst));

    e->packet_size = skb->len;
    bpf_printk("network_bpf: Packet size=%d", e->packet_size);

    if (eth_protocol == bpf_htons(ETH_P_IP)) { 
        struct iphdr ip;
        if (bpf_skb_load_bytes(skb, sizeof(struct ethhdr), &ip, sizeof(ip)) != 0) {
            bpf_printk("network_bpf: Failed to read IPv4 header");
            bpf_ringbuf_discard(e, 0);
            return TC_ACT_OK;
        }

        src_ip = ip.saddr;
        dst_ip = ip.daddr;
        protocol = ip.protocol;
        l4_offset = sizeof(struct ethhdr) + ip.ihl * 4;

        e->src_ip = src_ip;
        e->dst_ip = dst_ip;
        e->protocol = protocol;

        bpf_printk("network_bpf: IPv4 packet detected, src_ip=%pI4, dst_ip=%pI4, protocol=%d", &src_ip, &dst_ip, protocol);
    }

    if (protocol == IPPROTO_TCP) {
        struct tcphdr tcp;
        if (bpf_skb_load_bytes(skb, l4_offset, &tcp, sizeof(tcp)) != 0) {
            bpf_printk("network_bpf: Failed to read TCP header");
            bpf_ringbuf_discard(e, 0);
            return TC_ACT_OK;
        }

        src_port = bpf_ntohs(tcp.source);
        dst_port = bpf_ntohs(tcp.dest);
        e->src_port = src_port;
        e->dst_port = dst_port;

        bpf_printk("network_bpf: TCP detected, src_port=%d, dst_port=%d", src_port, dst_port);
    } 
    else if (protocol == IPPROTO_UDP) {
        struct udphdr udp;
        if (bpf_skb_load_bytes(skb, l4_offset, &udp, sizeof(udp)) != 0) {
            bpf_printk("network_bpf: Failed to read UDP header");
            bpf_ringbuf_discard(e, 0);
            return TC_ACT_OK;
        }

        src_port = bpf_ntohs(udp.source);
        dst_port = bpf_ntohs(udp.dest);
        e->src_port = src_port;
        e->dst_port = dst_port;

        bpf_printk("network_bpf: UDP detected, src_port=%d, dst_port=%d", src_port, dst_port);
    } 
    else if (protocol == IPPROTO_ICMP || protocol == IPPROTO_ICMPV6) {
        struct icmphdr icmp;
        if (bpf_skb_load_bytes(skb, l4_offset, &icmp, sizeof(icmp)) != 0) {
            bpf_printk("network_bpf: Failed to read ICMP header");
            bpf_ringbuf_discard(e, 0);
            return TC_ACT_OK;
        }

        bpf_printk("network_bpf: ICMP detected, type=%d, code=%d", icmp.type, icmp.code);

        // ICMP 응답 감지 (Echo Reply)
        if (icmp.type == 0) {
            bpf_printk("network_bpf: ICMP Echo Reply detected");
        }
    }

    bpf_ringbuf_submit(e, 0);
    return TC_ACT_OK;
}



#endif

