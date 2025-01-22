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

// // 파일 이름 인자가 있는 syscall
// static const int syscalls_with_filename_1[] = {
//     __NR_open, __NR_unlink, __NR_unlinkat, __NR_execve, __NR_execveat,
//     __NR_mkdir, __NR_mkdirat, __NR_rmdir, __NR_renameat, __NR_renameat2,
//     __NR_symlink, __NR_symlinkat, __NR_link, __NR_linkat,
//     __NR_chmod, __NR_fchmodat, __NR_chown, __NR_lchown, __NR_fchownat,
//     __NR_access, __NR_faccessat, __NR_stat, __NR_lstat, __NR_newfstatat,
//     __NR_truncate, __NR_readlink, __NR_readlinkat
// };
// static const int syscalls_with_filename_2[] = {
//     __NR_openat,
// };

// static __inline int has_filename_arg(int nr)
// {
//     for (int i=0; i < (int)(sizeof(syscalls_with_filename_1)/sizeof(int)); i++){
//         if (nr == syscalls_with_filename_1[i])
//             return 1;
//     }
//     for (int i=0; i < (int)(sizeof(syscalls_with_filename_2)/sizeof(int)); i++){
//         if (nr == syscalls_with_filename_2[i])
//             return 2;
//     }
//     return 0;
// }

SEC("tracepoint/raw_syscalls/sys_enter")
int sys_enter(struct trace_event_raw_sys_enter *ctx) {
    struct current_task ct = get_task_struct(BPF_CORE_READ(ctx, id));
    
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

    // // filename
    // int farg = has_filename_arg(ct.syscall_nr);
    // if (farg == 1) {
    //     const char *p = (const char*)BPF_CORE_READ(ctx, args[0]);
    //     bpf_probe_read_user_str(e->filename, MAX_FILENAME_LEN, p);
    // } else if (farg == 2) {
    //     const char *p = (const char*)BPF_CORE_READ(ctx, args[1]);
    //     bpf_probe_read_user_str(e->filename, MAX_FILENAME_LEN, p);
    // }

    // // argv
    // if (ct.syscall_nr == __NR_execve || ct.syscall_nr == __NR_execveat) {
    //     const char **argv = (const char**)ctx->args[1];
    //     #pragma unroll
    //     for (int i=0; i<MAX_ARGS; i++){
    //         const char *argp = 0;
    //         bpf_probe_read_user(&argp, sizeof(argp), &argv[i]);
    //         if (!argp) break;
    //         bpf_probe_read_user_str(e->argv[i], MAX_ARG_LEN, argp);
    //     }
    // }

    bpf_ringbuf_submit(e, 0);
    return 0;
}
