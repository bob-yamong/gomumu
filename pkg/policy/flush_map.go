package policy

import (
    "errors"
    "log"

    "github.com/cilium/ebpf"
    // bpf2go로 생성된 패키지 + alias 파일을 통해 RawtpBpfObjects를 공개
    rawtp_bpf "github.com/bob-yamong/gomumu/pkg/bpfGo/rawtp"
)

// FlushMonitoringMaps: container_pids, container_cgroup_id 맵을 모두 비움
func FlushMonitoringMaps(objs *rawtp_bpf.RawtpBpfObjects) error {
    if err := flushMapUint32(objs.ContainerPids); err != nil {
        log.Printf("FlushMonitoringMaps ContainerPids error: %v", err)
        return err
    }
    if err := flushMapUint64(objs.ContainerCgroupId); err != nil {
        log.Printf("FlushMonitoringMaps ContainerCgroupId error: %v", err)
        return err
    }
    return nil
}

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
