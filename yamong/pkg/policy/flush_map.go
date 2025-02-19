package policy

import (
	"errors"

	"github.com/cilium/ebpf"
	// bpf2go로 생성된 패키지 + alias 파일을 통해 RawtpBpfObjects를 공개
)

// flushMapUint32: ebpf.Map 내 (uint32 → ?) 엔트리를 전부 삭제
func flushMapUint32(m *ebpf.Map) error {
	var (
		prevKey uint32
		nextKey uint32
	)
	for {
		err := m.NextKey(&prevKey, &nextKey)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			break
		} else if err != nil {
			return err
		}
		if err := m.Delete(&nextKey); err != nil {
			return err
		}
		prevKey = nextKey
	}
	return nil
}

// flushMapUint64: ebpf.Map 내 (uint64 → ?) 엔트리를 전부 삭제
func flushMapUint64(m *ebpf.Map) error {
	var (
		prevKey uint64
		nextKey uint64
	)
	for {
		err := m.NextKey(&prevKey, &nextKey)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			break
		} else if err != nil {
			return err
		}
		if err := m.Delete(&nextKey); err != nil {
			return err
		}
		prevKey = nextKey
	}
	return nil
}
