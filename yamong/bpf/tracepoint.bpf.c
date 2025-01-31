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

// should monitor syscalls 함수를 넣어서 기존 tp처럼 특정 시스템콜만 모니터링 가능
__u64 count = 0;

static __always_inline struct current_task get_task_struct(__s32 syscall_nr) {
    struct current_task ct = {0};

    ct.timestamp = bpf_ktime_get_ns();
    struct task_struct *cur_task = (struct task_struct *)bpf_get_current_task();
    if (cur_task == NULL) {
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

SEC("tracepoint/raw_syscalls/sys_enter")
int sys_enter(struct trace_event_raw_sys_enter *ctx) {
    struct current_task ct = get_task_struct(BPF_CORE_READ(ctx, id));
    // bpf_printk("syscall: %d\n", ct.syscall_nr);
    
    // syscall map에서 이름을 확인
    char *syscall_name = bpf_map_lookup_elem(&syscall_map, &ct.syscall_nr);
    if (!syscall_name) {
        // 등록 안 된 syscall
        return 0;
    }
    __builtin_memcpy(ct.syscall, syscall_name, sizeof(ct.syscall));

    struct event_t *e = ring_buffer(ct);
    if (!e) {
        return 0;
    }

    e->args[0] = ctx->args[0];
    e->args[1] = ctx->args[1];
    e->args[2] = ctx->args[2];
    e->args[3] = ctx->args[3];
    e->args[4] = ctx->args[4];
    e->args[5] = ctx->args[5];

    bpf_ringbuf_submit(e, 0);
    
    return 0;
}

// 네트워크 패킷 모니터링
static inline int process_packet(struct trace_event_raw_net_dev_xmit *ctx, struct sk_buff *skb, bool is_outbound) {
    struct current_task ct = get_task_struct(ctx->common_type);
    struct event_t *event = ring_buffer(ct);
    if (!event) return 0;

    struct ethhdr eth;
    unsigned char *head;
    if (bpf_probe_read(&head, sizeof(head), &skb->head) ||
        bpf_probe_read(&eth, sizeof(eth), head)) {
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    // MAC 주소 기반 필터링
    if (bpf_map_lookup_elem(&mac_policy_map, eth.h_source)) {
        bpf_printk("Packet from restricted MAC: %x:%x:%x:%x:%x:%x\n",
                   eth.h_source[0], eth.h_source[1], eth.h_source[2],
                   eth.h_source[3], eth.h_source[4], eth.h_source[5]);
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    struct iphdr ip;
    __u16 network_header;
    if (bpf_probe_read(&network_header, sizeof(network_header), &skb->network_header) ||
        bpf_probe_read(&ip, sizeof(ip), head + network_header)) {
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    __u32 src_ip = ip.saddr;
    __u32 dst_ip = ip.daddr;
    __u16 protocol = ip.protocol;
    __u16 packet_size = skb->len;

    // 패킷 정책 검사
    if (!match_policy_network(ctx->common_type, src_ip, dst_ip, 0, 0, protocol, packet_size, is_outbound)) {
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    // PPS 및 패킷 크기 제한 검사
    if (check_pps_limit(src_ip, dst_ip) < 0 || check_packet_size_limit(src_ip, dst_ip, packet_size) < 0) {
        bpf_printk("Packet rejected: src_ip=%u, dst_ip=%u, size=%u\n", src_ip, dst_ip, packet_size);
        bpf_ringbuf_discard(event, 0);
        return 0;
    }

    event->ip = src_ip;
    event->dst_ip = dst_ip;
    event->task.timestamp = bpf_ktime_get_ns();
    event->protocol = protocol;
    event->packet_size = packet_size;
    event->is_outgoing = is_outbound;
    __builtin_memcpy(event->mac_src, eth.h_source, 6);
    __builtin_memcpy(event->mac_dst, eth.h_dest, 6);

    // 프로토콜별 처리
    if (protocol == IPPROTO_ICMP) {
        struct icmphdr icmp;
        if (!bpf_probe_read(&icmp, sizeof(icmp), head + network_header + sizeof(ip))) {
            event->port = icmp.type;
        }
    } else if (protocol == IPPROTO_TCP) {
        struct tcphdr tcp;
        if (!bpf_probe_read(&tcp, sizeof(tcp), head + network_header + sizeof(ip))) {
            event->port = bpf_ntohs(tcp.dest);
        }
    } else if (protocol == IPPROTO_UDP) {
        struct udphdr udp;
        if (!bpf_probe_read(&udp, sizeof(udp), head + network_header + sizeof(ip))) {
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

// 수신 패킷 감지
SEC("tracepoint/net/netif_receive_skb")
int trace_netif_receive_skb(struct trace_event_raw_netif_receive_skb *ctx) {
    struct sk_buff *skb = (struct sk_buff *)ctx->skbaddr;
    return process_packet(ctx, skb, false);
}
