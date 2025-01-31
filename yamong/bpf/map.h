#ifndef MAP_H
#define MAP_H

#include <bpf/bpf_helpers.h>

// syscall 이름 매핑
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, char[16]);
} syscall_map SEC(".maps");

// ringbuf
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} rb SEC(".maps");


// 네트워크 정책 맵 (Inbound / Outbound 포함)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);          // 정책 ID (보통 IP 사용)
    __type(value, struct policy); // 정책 구조체
} policy_map SEC(".maps");

// 패킷 통계 맵 (PPS 및 패킷 크기 제한)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);          // src_ip + dst_ip (해시 키)
    __type(value, struct packet_stats);
} packet_stats_map SEC(".maps");

// MAC 주소 기반 필터링 맵
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u8[6]);        // MAC 주소
    __type(value, __u32);        // 정책 플래그
} mac_policy_map SEC(".maps");

#endif /* MAP_H */
