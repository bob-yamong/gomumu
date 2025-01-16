// pkg/flush_map.go
package pkg

import (
	"errors"
	"rawtp_go/RawTpBpf"

	"github.com/cilium/ebpf"
)

// FlushMonitoringMaps: container_pids, container_cgroup_id를 비움
func FlushMonitoringMaps(objs *RawTpBpf.RawTpBpfObjects) error {
	if err := flushMapUint32(objs.RawTpBpfMaps.ContainerPids); err != nil {
		return err
	}
	if err := flushMapUint64(objs.RawTpBpfMaps.ContainerCgroupId); err != nil {
		return err
	}
	return nil
}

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
