#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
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
    // bpf_printk("syscall: %d\n", ct.syscall_nr);

    struct policy_key key = {};
    
    key.pid_ns_id = BPF_CORE_READ(task, nsproxy, pid_ns_for_children, ns.inum);
    key.mnt_ns_id = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
    
    struct policy_value *value = bpf_map_lookup_elem(&syscall_map, &key);

    if (value) {
        for (int i = 0; i < MAX_SYSCALLS; i++) {
            if (value->syscall_ids[i] == ct.syscall_nr) {
                break;
            }
            if (i == MAX_SYSCALLS - 1) {
                return 0;
            }
        }
    } else {
        return 0;
    }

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
