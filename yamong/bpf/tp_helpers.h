#ifndef TP_HELPERS_H
#define TP_HELPERS_H

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include <sys/syscall.h>
#include "tp_struct.h"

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

#ifndef IFNAMSIZ
#define IFNAMSIZ 16
#endif

// inner map 템플릿: key는 __u64 (예: 컨테이너의 cgroupID), value는 int (존재 여부)
// 최대 64개의 엔트리를 허용 (필요에 따라 조정)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __uint(key_size, sizeof(__u64));
    __uint(value_size, sizeof(__u32));
} inner_map_template SEC(".maps") = {};

// monitored_devices outer map: key는 [IFNAMSIZ] 바이트 (ethernet device name)
// 값은 inner map FD를 저장하며 inner map 템플릿은 inner_map_template을 사용합니다.
struct {
    __uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
    __uint(max_entries, 1024);
    __uint(key_size, IFNAMSIZ);
    __uint(value_size, sizeof(__u32));
    __array(values, inner_map_template);
} monitored_devices SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __uint(key_size, sizeof(struct policy_key));
    __uint(value_size, sizeof(struct policy_value));
} syscall_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __uint(key_size, sizeof(struct policy_key));
    __uint(value_size, sizeof(struct network_policy_value));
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
    struct event_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) {
        return NULL;
    }
    count++;
    e->task = ct;
    e->task.count = count;
    return e;
}

static inline int process_packet(void *ctx, bool is_outbound) {
    struct sk_buff *skb = is_outbound
        ? (struct sk_buff *)BPF_CORE_READ(((struct trace_event_raw_net_dev_xmit *)ctx), skbaddr)
        : (struct sk_buff *)BPF_CORE_READ(((struct trace_event_raw_net_dev_rx_verbose_template *)ctx), skbaddr);
    if (!skb) {
        bpf_printk("network_bpf: skb is NULL");
        return 0;
    }
    
    char dev_name[IFNAMSIZ];
    if (bpf_probe_read_str(dev_name, sizeof(dev_name), BPF_CORE_READ(skb, dev)->name) < 0) {
        bpf_printk("network_bpf: Failed to read device name");
        return 0;
    }
    
    // outer map lookup: get inner map pointer by veth name
    void *inner_map = bpf_map_lookup_elem(&monitored_devices, dev_name);
    if (!inner_map) {
        return 0; // 해당 veth는 모니터링 대상이 아님
    }
    
    // 현재 컨텍스트의 cgroupID를 inner map의 키로 사용
    __u64 cgroup = bpf_get_current_cgroup_id();
    int *monitored = bpf_map_lookup_elem(inner_map, &cgroup);
    if (!monitored) {
        return 0; // 이 cgroupID는 모니터링 대상에 없음
    }

    __u16 eth_protocol = bpf_ntohs(BPF_CORE_READ(skb, protocol));
    __u16 network_header = BPF_CORE_READ(skb, network_header);
    unsigned char *head = BPF_CORE_READ(skb, head);
    if (!head) {
        bpf_printk("network_bpf: Failed to read skb->head");
        return 0;
    }
    
    struct ethhdr eth;
    if (bpf_probe_read_kernel(&eth, sizeof(eth), head) != 0) {
        bpf_printk("network_bpf: Failed to read Ethernet header");
        return 0;
    }
    
    __u32 src_ip = 0, dst_ip = 0;
    __u16 src_port = 0, dst_port = 0;
    __u8 protocol = 0;
    __u16 l4_offset = 0;
    
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    bpf_printk("network_bpf init: is_outbound=%d", is_outbound);
    
    struct current_task ct = init_context(0, task);
    struct event_t *e_ptr = ring_buffer(ct);
    if (!e_ptr) {
        bpf_printk("network_bpf: Failed to reserve space in ring buffer");
        return 0;
    }
    
    e_ptr->is_network_event = true;
    e_ptr->is_outgoing = is_outbound;
    
    bpf_probe_read_kernel(&e_ptr->mac_src, sizeof(e_ptr->mac_src), eth.h_source);
    bpf_probe_read_kernel(&e_ptr->mac_dst, sizeof(e_ptr->mac_dst), eth.h_dest);
    bpf_printk("network_bpf: src_mac=%pM, dst_mac=%pM", e_ptr->mac_src, e_ptr->mac_dst);
    
    e_ptr->packet_size = BPF_CORE_READ(skb, len);
    bpf_printk("network_bpf: packet_size=%d", e_ptr->packet_size);
    
    if (eth_protocol == ETH_P_IP) {
        struct iphdr ip;
        if (bpf_probe_read_kernel(&ip, sizeof(ip), head + network_header) != 0) {
            bpf_printk("network_bpf: Failed to read IPv4 header");
            bpf_ringbuf_discard(e_ptr, 0);
            return 0;
        }
        src_ip = ip.saddr;
        dst_ip = ip.daddr;
        protocol = ip.protocol;
        l4_offset = ip.ihl * 4;
        e_ptr->src_ip = src_ip;
        e_ptr->dst_ip = dst_ip;
        e_ptr->protocol = protocol;
        bpf_printk("network_bpf: IPv4 packet detected");
        bpf_printk("network_bpf: src_ip=%pI4, dst_ip=%pI4", &src_ip, &dst_ip);
    }
    
    if (protocol == IPPROTO_TCP) {
        struct tcphdr tcp;
        if (bpf_probe_read_kernel(&tcp, sizeof(tcp), head + network_header + l4_offset) != 0) {
            bpf_printk("network_bpf: Failed to read TCP header");
            bpf_ringbuf_discard(e_ptr, 0);
            return 0;
        }
        src_port = bpf_ntohs(tcp.source);
        dst_port = bpf_ntohs(tcp.dest);
        e_ptr->src_port = src_port;
        e_ptr->dst_port = dst_port;
        bpf_printk("network_bpf: TCP detected");
        bpf_printk("network_bpf: src_ip=%pI4, dst_ip=%pI4", &src_ip, &dst_ip);
        bpf_printk("network_bpf: src_port=%d, dst_port=%d", src_port, dst_port);
    } else if (protocol == IPPROTO_UDP) {
        struct udphdr udp;
        if (bpf_probe_read_kernel(&udp, sizeof(udp), head + network_header + l4_offset) != 0) {
            bpf_printk("network_bpf: Failed to read UDP header");
            bpf_ringbuf_discard(e_ptr, 0);
            return 0;
        }
        src_port = bpf_ntohs(udp.source);
        dst_port = bpf_ntohs(udp.dest);
        e_ptr->src_port = src_port;
        e_ptr->dst_port = dst_port;
        bpf_printk("network_bpf: UDP detected");
        bpf_printk("network_bpf: src_ip=%pI4, dst_ip=%pI4", &src_ip, &dst_ip);
        bpf_printk("network_bpf: src_port=%d, dst_port=%d", src_port, dst_port);
    } else if (protocol == IPPROTO_ICMP || protocol == IPPROTO_ICMPV6) {
        struct icmphdr icmp;
        if (bpf_probe_read_kernel(&icmp, sizeof(icmp), head + network_header + l4_offset) != 0) {
            bpf_printk("network_bpf: Failed to read ICMP header");
            bpf_ringbuf_discard(e_ptr, 0);
            return 0;
        }
        bpf_printk("network_bpf: ICMP detected");
        bpf_printk("network_bpf: src_ip=%pI4, dst_ip=%pI4", &src_ip, &dst_ip);
        bpf_printk("network_bpf: type=%d, code=%d", icmp.type, icmp.code);
    }
    
    bpf_ringbuf_submit(e_ptr, 0);
    return 0;
}

#endif
