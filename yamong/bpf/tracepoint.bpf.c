#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <sys/syscall.h>
#include "struct.h"
#include "map.h"

char LICENSE[] SEC("license") = "GPL";

// should monitor syscalls 함수를 넣어서 기존 tp처럼 특정 시스템콜만 모니터링 가능
__u64 count = 0;

// 필터링
static __always_inline int should_monitor(__u32 ppid, __u64 cg_id)
{
    // container_pids 맵에 ppid 있으면 모니터
    __u32 *val_pid = bpf_map_lookup_elem(&container_pids, &ppid);
    if (val_pid) {
        return 1;
    }
    // container_cgroup_id 맵에 cg_id 있으면 모니터
    __u64 *val_cg = bpf_map_lookup_elem(&container_cgroup_id, &cg_id);
    if (val_cg) {
        return 1;
    }
    return 0;
}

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

    if (!should_monitor(ct.pid, ct.cgroup_id)) {
        return 0;
    }
    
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
