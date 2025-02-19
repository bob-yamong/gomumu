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