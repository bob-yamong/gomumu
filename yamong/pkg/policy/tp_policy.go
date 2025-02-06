package policy

import (
	"fmt"

	"github.com/cilium/ebpf"
)

const (
	MAX_SYSCALLS = 64
)

// TPPolicyValue: 한 컨테이너(Pid/Mnt NS)에 대한 모니터링 할 시스템 콜 정책
type TPPolicyValue struct {
    Syscalls [MAX_SYSCALLS]uint32
}

// InitDefaultLSMPolicy: 예시로 policyMap에 임의 정책 넣기
func InitDefaultTPPolicy(policyMap *ebpf.Map) error {
    if policyMap == nil {
        return fmt.Errorf("policyMap is nil")
    }

    key := PolicyKey{
        PidNsID: 4026532669,
        MntNsID: 4026532666,
    }

    value := TPPolicyValue{
        Syscalls: [MAX_SYSCALLS]uint32{9, 10, 11, 12, 13, 14},    
    }

    if err := policyMap.Put(key, value); err != nil {
        return fmt.Errorf("policy map put failed: %w", err)
    }
    return nil
}