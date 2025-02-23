#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <sys/syscall.h>

#include "tp_helpers.h"

char LICENSE[] SEC("license") = "GPL";

SEC("tracepoint/raw_syscalls/sys_enter")
int sys_enter(struct trace_event_raw_sys_enter *ctx) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    
    if (!should_monitor(task)) {
        return 0;
    }

    struct current_task ct = init_context(BPF_CORE_READ(ctx, id), task);

    struct policy_key key = {};
    key.pid_ns_id = ct.pid_ns_id;
    key.mnt_ns_id = ct.mnt_ns_id;

    struct policy_value *value = bpf_map_lookup_elem(&syscall_map, &key);
    if (!value || ct.syscall_nr >= NUM_SYSCALLS || ct.syscall_nr < 0) {
        return 0;
    }

    if (value->syscall_ids[ct.syscall_nr] == 0) {
        return 0;
    }

    struct event_t *e = ring_buffer(ct);
    if (!e) {
        return 0;
    }

    #pragma unroll 
    for (int i = 0; i < 6; i++) {
        e->args[i] = BPF_CORE_READ(ctx, args[i]);
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

static inline int process_packet(struct trace_event_raw_net_dev_xmit *ctx, bool is_outbound) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    
    if (!should_monitor(task)) {
        return 0;
    }

    struct current_task ct = init_context(0, task);
    struct event_t *e = ring_buffer(ct);
    if (!e) {
        return 0;
    }

    struct sk_buff *skb = BPF_CORE_READ(ctx, skbaddr);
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

    struct policy_value *value = bpf_map_lookup_elem(&policy_map, &key);
    if (!value || (bpf_ntohs(e->protocol) & value->protocol_flags) == 0) {
        bpf_ringbuf_discard(e, 0);
        return 0;
    }

    e->is_outgoing = is_outbound;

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

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/net/net_dev_xmit")
int trace_net_dev_xmit(struct trace_event_raw_net_dev_xmit *ctx) {
    return process_packet(ctx, true);
}

SEC("tracepoint/net/net_dev_rx")
int trace_net_dev_rx(struct trace_event_raw_net_dev_xmit *ctx) {
    return process_packet(ctx, false);
}
