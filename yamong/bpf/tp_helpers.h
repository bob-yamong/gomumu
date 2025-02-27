#ifndef TP_HELPERS_H
#define TP_HELPERS_H

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "tp_struct.h"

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

static inline int process_packet(void *ctx, bool is_outbound) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    bpf_printk("network_bpf init");
    
    struct current_task ct = init_context(0, task);
    struct event_t *e = ring_buffer(ct);
    if (!e) {
        return 0;
    }
    
	e->is_network_event = true;	

    if (is_outbound) {
        // 송신 패킷 처리 (trace_event_raw_net_dev_xmit)
        struct trace_event_raw_net_dev_xmit *xmit_ctx = ctx;
        struct sk_buff *skb = (struct sk_buff *)BPF_CORE_READ(xmit_ctx, skbaddr);
        if (!skb) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }

        e->packet_size = BPF_CORE_READ(skb, len);
        e->protocol = BPF_CORE_READ(skb, protocol);
        __u16 network_header = BPF_CORE_READ(skb, network_header);
        unsigned char *head = BPF_CORE_READ(skb, head);

        struct ethhdr eth = {};
        if (bpf_probe_read_kernel(&eth, sizeof(eth), head) == 0) {
            __builtin_memcpy(e->mac_src, eth.h_source, 6);
            __builtin_memcpy(e->mac_dst, eth.h_dest, 6);
        }

        struct iphdr ip = {};
        if (bpf_probe_read_kernel(&ip, sizeof(ip), head + network_header) == 0) {
            e->src_ip = ip.saddr;
            e->dst_ip = ip.daddr;
        }

        struct policy_key key = {
            .pid_ns_id = ct.pid_ns_id,
            .mnt_ns_id = ct.mnt_ns_id
        };

        struct network_policy_value *value = bpf_map_lookup_elem(&network_map, &key);
        if (!value) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }

        // 프로토콜 필터링
        if (!(value->protocol_flags & (1 << bpf_ntohs(e->protocol)))) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }

        // 출발지/목적지 IP 검사 (0이면 모든 IP 허용)
        if ((value->src_ip != 0 && value->src_ip != e->src_ip) ||
            (value->dst_ip != 0 && value->dst_ip != e->dst_ip)) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }

        e->is_outgoing = is_outbound;

        // 프로토콜에 따른 포트 처리
        if (e->protocol == IPPROTO_ICMP) {
            struct icmphdr icmp = {};
            if (bpf_probe_read_kernel(&icmp, sizeof(icmp), head + network_header + sizeof(ip)) == 0) {
                e->port = icmp.type;
            }
        } else if (e->protocol == IPPROTO_TCP) {
            struct tcphdr tcp = {};
            if (bpf_probe_read_kernel(&tcp, sizeof(tcp), head + network_header + sizeof(ip)) == 0) {
                e->port = bpf_ntohs(tcp.dest);
            }
        } else if (e->protocol == IPPROTO_UDP) {
            struct udphdr udp = {};
            if (bpf_probe_read_kernel(&udp, sizeof(udp), head + network_header + sizeof(ip)) == 0) {
                e->port = bpf_ntohs(udp.dest);
            }
        } else {
            e->port = 0;
        }

        // 포트 필터링 (0이면 모든 포트 허용)
        if ((value->src_port != 0 && value->src_port != e->port) ||
            (value->dst_port != 0 && value->dst_port != e->port)) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }

        // 패킷 크기 검사
        if (value->packet_size_limit != 0 && e->packet_size > value->packet_size_limit) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }

        bpf_printk("network_bpf submit");

        bpf_ringbuf_submit(e, 0);
        return 0;
    } else {
        // 수신 패킷 처리 (trace_event_raw_net_dev_rx_verbose_template)
        struct trace_event_raw_net_dev_rx_verbose_template *rx_ctx = ctx;
        struct sk_buff *skb = (struct sk_buff *)BPF_CORE_READ(rx_ctx, skbaddr);
        if (!skb) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }

        e->packet_size = BPF_CORE_READ(skb, len);
        e->protocol = BPF_CORE_READ(skb, protocol);
        __u16 network_header = BPF_CORE_READ(skb, network_header);
        unsigned char *head = BPF_CORE_READ(skb, head);

        struct ethhdr eth = {};
        if (bpf_probe_read_kernel(&eth, sizeof(eth), head) == 0) {
            __builtin_memcpy(e->mac_src, eth.h_source, 6);
            __builtin_memcpy(e->mac_dst, eth.h_dest, 6);
        }

        struct iphdr ip = {};
        if (bpf_probe_read_kernel(&ip, sizeof(ip), head + network_header) == 0) {
            e->src_ip = ip.saddr;
            e->dst_ip = ip.daddr;
        }

        struct policy_key key = {
            .pid_ns_id = ct.pid_ns_id,
            .mnt_ns_id = ct.mnt_ns_id
        };

        struct network_policy_value *value = bpf_map_lookup_elem(&network_map, &key);
        if (!value) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }

        // 프로토콜 필터링
        if (!(value->protocol_flags & (1 << bpf_ntohs(e->protocol)))) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }

        // 출발지/목적지 IP 검사 (0이면 모든 IP 허용)
        if ((value->src_ip != 0 && value->src_ip != e->src_ip) ||
            (value->dst_ip != 0 && value->dst_ip != e->dst_ip)) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }

        e->is_outgoing = is_outbound;

        // 프로토콜에 따른 포트 처리
        if (e->protocol == IPPROTO_ICMP) {
            struct icmphdr icmp = {};
            if (bpf_probe_read_kernel(&icmp, sizeof(icmp), head + network_header + sizeof(ip)) == 0) {
                e->port = icmp.type;
            }
        } else if (e->protocol == IPPROTO_TCP) {
            struct tcphdr tcp = {};
            if (bpf_probe_read_kernel(&tcp, sizeof(tcp), head + network_header + sizeof(ip)) == 0) {
                e->port = bpf_ntohs(tcp.dest);
            }
        } else if (e->protocol == IPPROTO_UDP) {
            struct udphdr udp = {};
            if (bpf_probe_read_kernel(&udp, sizeof(udp), head + network_header + sizeof(ip)) == 0) {
                e->port = bpf_ntohs(udp.dest);
            }
        } else {
            e->port = 0;
        }

        // 포트 필터링 (0이면 모든 포트 허용)
        if ((value->src_port != 0 && value->src_port != e->port) ||
            (value->dst_port != 0 && value->dst_port != e->port)) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }

        // 패킷 크기 검사
        if (value->packet_size_limit != 0 && e->packet_size > value->packet_size_limit) {
            bpf_ringbuf_discard(e, 0);
            return 0;
        }

        bpf_printk("network_bpf submit");

        bpf_ringbuf_submit(e, 0);
        return 0;
    }
}



#endif
