package policy

const (
	MAX_SYSCALLS = 64
)

// TPPolicyValue: 한 컨테이너(Pid/Mnt NS)에 대한 모니터링 할 시스템 콜 정책
type TPPolicyValue struct {
    Syscalls [MAX_SYSCALLS]uint32
}