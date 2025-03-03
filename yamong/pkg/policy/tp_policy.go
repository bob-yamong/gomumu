package policy

import (
	"fmt"

	"github.com/cilium/ebpf"
)

const (
	NUM_SYSCALLS = 512

	// Protocol Flags
	PROTOCOL_TCP  = 1 << 1
	PROTOCOL_UDP  = 1 << 6
	PROTOCOL_ICMP = 1 << 17

)

// TPPolicyValue: 한 컨테이너(Pid/Mnt NS)에 대한 모니터링 할 시스템 콜 정책
type TPPolicyValue struct {
	Syscalls [NUM_SYSCALLS]uint32
}

// NetworkPolicyValue 네트워크 정책
type NetworkPolicyValue struct {
    ProtocolFlags   uint32 // 4 bytes
    SrcIP           uint32 // 4 bytes
	SrcSubnetMask   uint32 // 4 bytes
    DstIP           uint32 // 4 bytes
	DstSubnetMask   uint32 // 4 bytes
    SrcPort         uint16 // 2 bytes
    DstPort         uint16 // 2 bytes
    PacketSizeLimit uint16 // 2 bytes
    IsOutgoing      uint8  // 1 byte
}


// InitDefaultTPPolicy: 예시로 syscallMap에 임의 정책 넣기
func InitDefaultTPPolicy(syscallMap *ebpf.Map) error {
	if syscallMap == nil {
		return fmt.Errorf("policyMap is nil")
	}

	key := PolicyKey{
		PidNsID: 4026532779,
		MntNsID: 4026532776,
	}
	value := TPPolicyValue{}
	value.Syscalls[41] = 1
	value.Syscalls[42] = 1
	value.Syscalls[44] = 1
	value.Syscalls[45] = 1
	value.Syscalls[3] = 1

	if err := syscallMap.Put(key, value); err != nil {
		return fmt.Errorf("syscall map put failed: %w", err)
	}
	return nil
}


// InitDefaultNetworkPolicy 함수에서 수정된 코드 적용
func InitDefaultNetworkPolicy(networkMap *ebpf.Map) error {
	if networkMap == nil {
		return fmt.Errorf("networkMap is nil")
	}

	key := PolicyKey{
		PidNsID: 4026532958,
		MntNsID: 4026532955,
	}
	netValue := NetworkPolicyValue{}
	netValue.ProtocolFlags = PROTOCOL_TCP | PROTOCOL_UDP | PROTOCOL_ICMP
	netValue.SrcIP = 0
	netValue.SrcSubnetMask = 0
	netValue.DstIP = 0
	netValue.DstSubnetMask = 0
	netValue.SrcPort = 0
	netValue.DstPort = 0
	netValue.PacketSizeLimit = 1500
	netValue.IsOutgoing = 1

	if err := networkMap.Put(key, netValue); err != nil {
		return fmt.Errorf("network map put failed: %w", err)
	}

	return nil
}
