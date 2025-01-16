// pkg/syscall_list.go
package pkg

import (
	// "github.com/cilium/ebpf"
	"log"
	"rawtp_go/RawTpBpf"
)

// InitSyscallMap: syscall 번호→문자열 매핑
func InitSyscallMap(objs RawTpBpf.RawTpBpfObjects) error {
	syscalls := []struct {
		nr   uint32
		name string
	}{
		{0, "read"}, {1, "write"}, {60, "exit"},
		{57, "fork"}, {59, "execve"}, {2, "open"},
		{257, "openat"}, {87, "unlink"},
		// ... 필요하면 전체 목록 추가
	}
	for _, s := range syscalls {
		var val [16]byte
		copy(val[:], s.name)
		if err := objs.RawTpBpfMaps.SyscallMap.Put(s.nr, val); err != nil {
			log.Printf("syscallMap.Put nr=%d name=%s err=%v", s.nr, s.name, err)
		}
	}
	return nil
}
