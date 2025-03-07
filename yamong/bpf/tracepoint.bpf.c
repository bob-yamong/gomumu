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
    
    if (!should_monitor(task, POLICY_TP)) {
        return 0;
    }

    bpf_printk("sys_enter");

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

    e -> is_network_event = false;

    #pragma unroll
    for (int i = 0; i < 6; i++) {
        e->args[i] = BPF_CORE_READ(ctx, args[i]);
    }

    bpf_printk("sysenter submit pid_namespaceid: %u, mount_namespaceid: %u, syscall: %d", e -> task.pid_ns_id, e->task.mnt_ns_id, ct.syscall_nr);

    bpf_ringbuf_submit(e, 0);
    return 0;
}



SEC("classifier")
int tc_network_monitor(struct __sk_buff *skb) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    if (!should_monitor(task, POLICY_NETWORK)) {
        return TC_ACT_OK;
    }

    struct policy_key key = {
        .pid_ns_id = BPF_CORE_READ(task, nsproxy, pid_ns_for_children, ns.inum),
        .mnt_ns_id = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum)
    };

    struct network_policy_value *policy = bpf_map_lookup_elem(&network_map, &key);
    if (!policy) {
        bpf_printk("network_bpf: No network policy found, skipping packet");
        return TC_ACT_OK;
    }

    bpf_printk("network_bpf: Processing TC packet with policy");

    return process_packet(skb);  // ✅ TC 기반 패킷 처리
}

