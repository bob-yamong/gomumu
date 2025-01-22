package syscalls

import (
	"fmt"

	"github.com/cilium/ebpf"
)

// SyscallNameMap: syscall 번호 -> 문자열
// 실제로는 모든 syscall 번호를 넣을 수도 있고, 필요한 것만 넣을 수도 있음
var SyscallNameMap = map[int]string{
    0:   "read",
    1:   "write",
    2:   "open",
    3:   "close",
    // ... etc.
    59:  "execve",
    // ...
}

// PopulateSyscallMap updates the eBPF map with (syscall_nr -> name) pairs
func PopulateSyscallMap(m *ebpf.Map) error {
    if m == nil {
        return fmt.Errorf("PopulateSyscallMap: map is nil")
    }

    // 맵 선언 시, key= int, value= char[16] 라고 가정했으므로
    // 여기서 value는 길이 16인 바이트 배열로 만들고, 이름을 복사
    for nr, name := range SyscallNameMap {
        nr32 := uint32(nr)
        // 최대 16 바이트로 가정
        var val [16]byte
        if len(name) >= 16 {
            copy(val[:], name[:16])
        } else {
            copy(val[:], name)
        }

        // cilium/ebpf v0.17.x에서 "UpdateUnsafe" 대신 "Update" 사용
        // key, value는 포인터나 값으로 전달 가능 (버전마다 다름)
        // 일반적으로 아래처럼 &nr, &val로 넘기면 됩니다.
        if err := m.Update(&nr32, &val, ebpf.UpdateAny); err != nil {
            return fmt.Errorf("failed to update syscall_map: key=%d val=%s: %w", nr, name, err)
        }
    }
    return nil
}
