#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <sys/syscall.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmp.h>
#include "struct.h"
#include "map.h"

char LICENSE[] SEC("license") = "GPL";

__u64 count = 0;

static __always_inline struct current_task get_task_struct(__s32 syscall_nr) {
    struct current_task ct = {0};
    ct.timestamp = bpf_ktime_get_ns();
    struct task_struct *cur_task = (struct task_struct *)bpf_get_current_task();
    if (!cur_task) {
        bpf_printk("failed to get cur task\n");
        return ct;
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();
    
    ct.syscall_nr = syscall_nr;
    ct.cgroup_id = bpf_get_current_cgroup_id();
    ct.pid_namespace = BPF_CORE_READ(cur_task, nsproxy, pid_ns_for_children, ns.inum);
    ct.mnt_namespace = BPF_CORE_READ(cur_task, nsproxy, mnt_ns, ns.inum);
    ct.ppid = BPF_CORE_READ(cur_task, real_parent, tgid);
    ct.pid = pid_tgid >> 32;
    ct.tid = (__u32)pid_tgid;
    ct.uid = uid_gid;
    ct.gid = uid_gid >> 32;
    bpf_get_current_comm(&ct.comm, sizeof(ct.comm));

    return ct;
}

static __always_inline struct event_t *ring_buffer(struct current_task ct) {
    struct event_t *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) return NULL;
    count++;
    e->task = ct;
    e->task.count = count;
    return e;
}

// 패킷 정책 검사 함수
static inline int match_policy_network(__u32 src_ip, __u32 dst_ip, __u16 protocol, __u16 packet_size, bool is_outbound) {
    struct policy *pol = bpf_map_lookup_elem(&policy_map, &dst_ip);
    if (!pol) return 0;
    if (protocol & pol->protocol_flags) return 1;
    return 0;
}

// PPS 검사
static inline int check_pps_limit(__u32 src_ip, __u32 dst_ip) {
    __u64 key = ((__u64)src_ip << 32) | dst_ip;
    struct packet_stats *stats = bpf_map_lookup_elem(&packet_stats_map, &key);
    if (!stats) return 0;
    return (stats->pps > 1000) ? -1 : 0;
}

// 패킷 크기 검사
static inline int check_packet_size_limit(__u32 src_ip, __u32 dst_ip, __u16 packet_size) {
    __u64 key = ((__u64)src_ip << 32) | dst_ip;
    struct packet_stats *stats = bpf_map_lookup_elem(&packet_stats_map, &key);
    if (!stats) return 0;
    return (packet_size > 1500) ? -1 : 0;
}

// 네트워크 패킷 모니터링
static inline int process_packet(struct trace_event_raw_net_dev_xmit *ctx, struct sk_buff *skb, bool is_outbound) {
    struct current_task ct = get_task_struct(0);
    struct event_t *event = ring_buffer(ct);
    if (!event) return 0;

    __u16 packet_size = 0;
    __u16 protocol = 0;
    struct ethhdr eth = {0};
    unsigned char *head = NULL;
    __u16 network_header = 0;
    
    if (skb) {
        BPF_CORE_READ_INTO(&packet_size, skb, len);
        BPF_CORE_READ_INTO(&protocol, skb, protocol);
        BPF_CORE_READ_INTO(&network_header, skb, network_header);
        BPF_CORE_READ_INTO(&head, skb, head);
    }

    // MAC 주소 읽기
    if (bpf_probe_read_kernel(&eth, sizeof(eth), head)) {
        __builtin_memcpy(event->mac_src, eth.h_source, 6);
        __builtin_memcpy(event->mac_dst, eth.h_dest, 6);
    }

    __u32 src_ip = 0, dst_ip = 0;
    struct iphdr ip = {0};
    if (bpf_probe_read_kernel(&ip, sizeof(ip), head + network_header)) {
        src_ip = ip.saddr;
        dst_ip = ip.daddr;
    }

    // 정책 검사
    if (!match_policy_network(src_ip, dst_ip, protocol, packet_size, is_outbound)) {
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    // PPS 및 패킷 크기 검사 추가
    if (check_pps_limit(src_ip, dst_ip) < 0 || check_packet_size_limit(src_ip, dst_ip, packet_size) < 0) {
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    event->ip = src_ip;
    event->dst_ip = dst_ip;
    event->protocol = protocol;
    event->packet_size = packet_size;
    event->is_outgoing = is_outbound;

    // 프로토콜별 처리
    if (protocol == IPPROTO_ICMP) {
        struct icmphdr icmp;
        if (bpf_probe_read_kernel(&icmp, sizeof(icmp), head + network_header + sizeof(ip))) {
            event->port = icmp.type;
        }
    } else if (protocol == IPPROTO_TCP) {
        struct tcphdr tcp;
        if (bpf_probe_read_kernel(&tcp, sizeof(tcp), head + network_header + sizeof(ip))) {
            event->port = bpf_ntohs(tcp.dest);
        }
    } else if (protocol == IPPROTO_UDP) {
        struct udphdr udp;
        if (bpf_probe_read_kernel(&udp, sizeof(udp), head + network_header + sizeof(ip))) {
            event->port = bpf_ntohs(udp.dest);
        }
    } else {
        event->port = 0;
    }

    bpf_ringbuf_submit(event, 0);
    return 0;
}

// 송신 패킷 감지
SEC("tracepoint/net/net_dev_xmit")
int trace_net_dev_xmit(struct trace_event_raw_net_dev_xmit *ctx) {
    struct sk_buff *skb = (struct sk_buff *)ctx->skbaddr;
    return process_packet(ctx, skb, true);
}

// 수신 패킷 감지 (`net_dev_rx` 사용)
SEC("tracepoint/net/net_dev_rx")
int trace_netif_receive_skb(struct trace_event_raw_net_dev_xmit *ctx) {
    return process_packet(ctx, NULL, false);
}
