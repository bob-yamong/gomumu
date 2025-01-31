#ifndef STRUCT_H
#define STRUCT_H

struct current_task {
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
    __u8 syscall[16];
};


struct event_t {
    struct current_task task;
    
    // 시스템 콜 정보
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

    // 네트워크 이벤트 정보
    __u32 ip;              // 소스 IP (IPv4)
    __u32 dst_ip;          // 목적지 IP (IPv4)
    __u8 ipv6_src[16];     // 소스 IPv6
    __u8 ipv6_dst[16];     // 목적지 IPv6
    __u16 port;            // 목적지 포트
    __u16 addr_family;     // 주소 패밀리 (AF_INET, AF_INET6 등)
    __u8 protocol;         // 프로토콜 (TCP, UDP, ICMP 등)
    __u16 packet_size;     // 패킷 크기
    bool is_outgoing;      // 송수신 여부 (1 = 송신, 0 = 수신)
    
    // MAC 주소 정보
    __u8 mac_src[6];       // 소스 MAC 주소
    __u8 mac_dst[6];       // 목적지 MAC 주소
};

// 네트워크 정책 구조체
struct policy {
    __u32 ip_cidr;        // IP CIDR
    __u32 mask;           // 서브넷 마스크
    __u16 port_min;       // 최소 포트
    __u16 port_max;       // 최대 포트
    __u8 protocol_flags;  // 프로토콜 활성화 플래그 (비트마스크)
};

#endif
