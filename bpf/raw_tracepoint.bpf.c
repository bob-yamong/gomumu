// bpf/raw_tracepoint.bpf.c
// ---------------------------------------------------------
// CO-RE eBPF (tracepoint: raw_syscalls/sys_enter)
// ---------------------------------------------------------

//go:build ignore
#include "../../../vmlinux/vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <sys/syscall.h>

#define TASK_COMM_LEN 16
#define MAX_FILENAME_LEN 256
#define MAX_ARGS 10
#define MAX_ARG_LEN 128
#define MAX_CGROUP_NAME_LEN 64

struct event {
    __u64 timestamp;
    __u64 cnt;
    __u32 pid;
    __u32 tid;
    __u32 gid;
    __u32 ppid;
    __u32 uid;
    __u32 syscall_nr;
    char comm[TASK_COMM_LEN];
    char syscall[16];
    __u64 args[6];
    char filename[MAX_FILENAME_LEN];
    char argv[MAX_ARGS][MAX_ARG_LEN];
    __u64 cgroup_id;
    char cgroup_name[MAX_CGROUP_NAME_LEN];
    __u64 error_cnt;
} __attribute__((packed));

// syscall 이름 매핑
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, char[16]);
} syscall_map SEC(".maps");

// 링버퍼
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 28); // 128MB
} events_1 SEC(".maps");

// 모니터링할 컨테이너 PID
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u32);
} container_pids SEC(".maps");

// 모니터링할 컨테이너 cgroup_id
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, __u64);
} container_cgroup_id SEC(".maps");

static __u64 cnt = 0;
static __u64 err_cnt = 0;

// cgroup_name 얻는 예시
// static __always_inline int get_cgroup_name(char *buf, size_t sz)
// {
//     struct task_struct *cur_tsk = (struct task_struct*)bpf_get_current_task();
//     if (!cur_tsk) {
//         return -1;
//     }

//     // 커널 버전에 따라 subsys[cgrp_id]가 다를 수 있음 (CO-RE)
//     const int cgrp_id = memory_cgrp_id;
//     const char *name = BPF_CORE_READ(cur_tsk, cgroups, subsys[cgrp_id], cgroup, kn, name);
//     if (bpf_probe_read_kernel_str(buf, sz, name) < 0) {
//         return -1;
//     }
//     return 0;
// }

// 필터링
// static __always_inline int should_monitor(__u32 ppid, __u64 cg_id)
// {
//     // container_pids 맵에 ppid 있으면 모니터
//     __u32 *val_pid = bpf_map_lookup_elem(&container_pids, &ppid);
//     if (val_pid) {
//         return 1;
//     }
//     // container_cgroup_id 맵에 cg_id 있으면 모니터
//     __u64 *val_cg = bpf_map_lookup_elem(&container_cgroup_id, &cg_id);
//     if (val_cg) {
//         return 1;
//     }
//     return 0;
// }

// 파일 이름 인자가 있는 syscall
static const int syscalls_with_filename_1[] = {
    __NR_open, __NR_unlink, __NR_unlinkat, __NR_execve, __NR_execveat,
    __NR_mkdir, __NR_mkdirat, __NR_rmdir, __NR_renameat, __NR_renameat2,
    __NR_symlink, __NR_symlinkat, __NR_link, __NR_linkat,
    __NR_chmod, __NR_fchmodat, __NR_chown, __NR_lchown, __NR_fchownat,
    __NR_access, __NR_faccessat, __NR_stat, __NR_lstat, __NR_newfstatat,
    __NR_truncate, __NR_readlink, __NR_readlinkat
};
static const int syscalls_with_filename_2[] = {
    __NR_openat,
};

static __inline int has_filename_arg(int nr)
{
    for (int i=0; i < (int)(sizeof(syscalls_with_filename_1)/sizeof(int)); i++){
        if (nr == syscalls_with_filename_1[i])
            return 1;
    }
    for (int i=0; i < (int)(sizeof(syscalls_with_filename_2)/sizeof(int)); i++){
        if (nr == syscalls_with_filename_2[i])
            return 2;
    }
    return 0;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 pid = id >> 32;
    __u32 tid = id & 0xffffffff;

    __u64 uid_gid = bpf_get_current_uid_gid();
    __u32 uid = uid_gid & 0xffffffff;
    __u32 gid = uid_gid >> 32;

    // parent pid
    struct task_struct *task = (struct task_struct*)bpf_get_current_task();
    __u32 ppid = BPF_CORE_READ(task, real_parent, tgid);

    // cgroup id
    __u64 cgrp_id = bpf_get_current_cgroup_id();
    // if (!should_monitor(ppid, cgrp_id)) {
    //     return 0;
    // }

    // // 혹시 맵에 없으면 추가(선택적)
    // __u64 dummy = 1;
    // __u64 *ex = bpf_map_lookup_elem(&container_cgroup_id, &cgrp_id);
    // if (!ex) {
    //     bpf_map_update_elem(&container_cgroup_id, &cgrp_id, &dummy, BPF_ANY);
    // }

    // syscall map에서 이름을 확인
    __u64 sysnr = ctx->id;
    char *sc_name = bpf_map_lookup_elem(&syscall_map, &sysnr);
    if (!sc_name) {
        // 등록 안 된 syscall
        return 0;
    }

    // ringbuf
    struct event *e = bpf_ringbuf_reserve(&events_1, sizeof(*e), 0);
    if (!e) {
        __sync_fetch_and_add(&err_cnt, 1);
        return 0;
    }

    __sync_fetch_and_add(&cnt, 1);

    e->error_cnt = err_cnt;
    e->timestamp = bpf_ktime_get_ns();
    e->cnt = cnt;
    e->pid = pid;
    e->tid = tid;
    e->ppid = ppid;
    e->uid = uid;
    e->gid = gid;
    e->syscall_nr = (unsigned)sysnr;
    e->cgroup_id = cgrp_id;

    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    __builtin_memcpy(e->syscall, sc_name, 16);

    e->args[0] = ctx->args[0];
    e->args[1] = ctx->args[1];
    e->args[2] = ctx->args[2];
    e->args[3] = ctx->args[3];
    e->args[4] = ctx->args[4];
    e->args[5] = ctx->args[5];

    // filename
    // __builtin_memset(e->filename, 0, MAX_FILENAME_LEN);
    int farg = has_filename_arg(sysnr);
    if (farg == 1) {
        const char *p = (const char*)BPF_CORE_READ(ctx, args[0]);
        bpf_probe_read_user_str(e->filename, MAX_FILENAME_LEN, p);
    } else if (farg == 2) {
        const char *p = (const char*)BPF_CORE_READ(ctx, args[1]);
        bpf_probe_read_user_str(e->filename, MAX_FILENAME_LEN, p);
    }

    // argv
    // #pragma unroll
    // for (int i=0; i<MAX_ARGS; i++){
    //     __builtin_memset(e->argv[i], 0, MAX_ARG_LEN);
    // }
    if (sysnr == __NR_execve || sysnr == __NR_execveat) {
        const char **argv = (const char**)ctx->args[1];
        #pragma unroll
        for (int i=0; i<MAX_ARGS; i++){
            const char *argp = 0;
            bpf_probe_read_user(&argp, sizeof(argp), &argv[i]);
            if (!argp) break;
            bpf_probe_read_user_str(e->argv[i], MAX_ARG_LEN, argp);
        }
    }

    // cgroup_name
    // __builtin_memset(e->cgroup_name, 0, MAX_CGROUP_NAME_LEN);
    // if (get_cgroup_name(e->cgroup_name, MAX_CGROUP_NAME_LEN) < 0) {
    //     __builtin_memcpy(e->cgroup_name, "Unknown", 7);
    // }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
