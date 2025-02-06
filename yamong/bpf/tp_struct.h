#ifndef TP_BPF_H
#define TP_BPF_H

#define MAX_SYSCALLS 64

struct current_task  {
    __u64 count;
    __u64 timestamp;
    __s32 syscall_nr;
    __u64 cgroup_id;
    __u32 pid_namespace;
    __u32 mnt_namespace;
    __u32 ppid;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 gid;
    __u8 comm[16];
};

struct event_t {
    struct current_task task;
    __s64 ret;
    __u64 args[6];

    __s32 arg_s32[6];
    __u32 arg_u32[6];
    __s64 arg_s64[6];
    __u64 arg_u64[6];
    __u8 arg_str[256];
    __u8 arg_str2[256];
    __u8 filesystem_type[32];

    bool is_enter;
    bool is_valid;
    bool is_null;

    __u32 ip;
    __u16 port;
    __u16 addr_family;
    __u8 ipv6_addr[16];
};

struct policy_key {
    __u32 pid_ns_id;
    __u32 mnt_ns_id;
};

struct policy_value {
    __u32 syscall_ids[MAX_SYSCALLS];
};

#endif