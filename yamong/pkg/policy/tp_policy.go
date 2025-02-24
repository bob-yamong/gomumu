package policy

import (
	"fmt"

	"github.com/cilium/ebpf"
)

const (
	NUM_SYSCALLS = 512
)

// TPPolicyValue: 한 컨테이너(Pid/Mnt NS)에 대한 모니터링 할 시스템 콜 정책
type TPPolicyValue struct {
    Syscalls [NUM_SYSCALLS]uint32
}

// NetworkPolicyValue 네트워크 정책
type NetworkPolicyValue struct {
	ProtocolFlags   uint32 // 허용할 프로토콜 (TCP, UDP, ICMP 등)
	SrcIP           uint32 // 허용할 출발지 IP (0이면 제한 없음)
	DstIP           uint32 // 허용할 목적지 IP (0이면 제한 없음)
	SrcPort         uint16 // 허용할 출발지 포트 (0이면 제한 없음)
	DstPort         uint16 // 허용할 목적지 포트 (0이면 제한 없음)
	PacketSizeLimit uint16 // 최대 허용 패킷 크기 (0이면 제한 없음)
	IsOutgoing      bool   // true면 Outbound 트래픽만 허용
}


// InitDefaultTPPolicy: 예시로 syscallMap에 임의 정책 넣기
func InitDefaultTPPolicy(syscallMap *ebpf.Map) error {
    if syscallMap == nil {
        return fmt.Errorf("policyMap is nil")
    }

    key := PolicyKey{
        PidNsID: 4026532712,
        MntNsID: 4026532709,
    }

    value := TPPolicyValue{}
    value.Syscalls[2] = 1
    value.Syscalls[8] = 1
    value.Syscalls[9] = 1
    value.Syscalls[47] = 1
    value.Syscalls[257] = 1

    if err := syscallMap.Put(key, value); err != nil {
        return fmt.Errorf("syscall map put failed: %w", err)
    }
    return nil
}

func InitDefaultNetworkPolicy(networkMap *ebpf.Map) error {
	if networkMap == nil {
		return fmt.Errorf("networkMap is nil")
	}

	key := PolicyKey{
		PidNsID: 4026532712,
		MntNsID: 4026532709,
	}

	netValue := NetworkPolicyValue{}
	netValue.ProtocolFlags = (1 << 6) | (1 << 17) | (1 << 1) 
	netValue.SrcIP = 0       
	netValue.DstIP = 0    
	netValue.SrcPort = 0       
	netValue.DstPort = 0       
	netValue.PacketSizeLimit = 1500 
	netValue.IsOutgoing = true 

	if err := networkMap.Put(key, netValue); err != nil {
		return fmt.Errorf("network map put failed: %w", err)
	}

	return nil
}
