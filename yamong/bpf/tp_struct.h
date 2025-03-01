#ifndef TP_STRUCT_H
#define TP_STRUCT_H

#define NUM_SYSCALLS 512

enum POLICY_TYPE {
    POLICY_TP,
    POLICY_NETWORK
};

struct __attribute__((packed)) current_task {
    __u64 count;
    __u64 timestamp;
    __s32 syscall_nr;
    __u64 cgroup_id;
    __u32 pid_ns_id;
    __u32 mnt_ns_id;
    __u32 ppid;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 gid;
    __u8  comm[16];
};

struct __attribute__((packed)) event_t {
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
    bool is_network_event;

    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port; 
    __u16 packet_size;
    __u16 addr_family;
    __u8 ipv6_addr[16];
    __u16 protocol;
    __u8 mac_src[6];
    __u8 mac_dst[6];
    bool is_outgoing;
};

struct __attribute__((packed)) policy_key {
    __u32 pid_ns_id;
    __u32 mnt_ns_id;
};

struct __attribute__((packed)) policy_value {
    __u32 syscall_ids[NUM_SYSCALLS];
};

struct __attribute__((packed)) network_policy_value {
    __u32 protocol_flags; 
    __u32 src_ip;
    __u32 src_subnet_mask;
    __u32 dst_ip;
    __u32 dst_subnet_mask;         
    __u16 src_port; 
    __u16 dst_port;   
    __u16 packet_size_limit; 
    bool is_outgoing;  
};

#endif
