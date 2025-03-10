package util

import (
	"errors"

	"github.com/cilium/ebpf"
)

// FlushMapUint32: ebpf.Map 내 (uint32 → ?) 엔트리를 전부 삭제
func FlushMapUint32(m *ebpf.Map) error {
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

// FlushMapUint64: ebpf.Map 내 (uint64 → ?) 엔트리를 전부 삭제
func FlushMapUint64(m *ebpf.Map) error {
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

// FlushMapIFNAMSIZ: ebpf.Map 내 [16]byte 키의 엔트리를 전부 삭제
func FlushMapIFNAMSIZ(m *ebpf.Map) error {
	var (
		prevKey [16]byte
		nextKey [16]byte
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

// FlushMapOfMaps flushes a map-in-map structure.
// Outer map key: [16]byte (ethernet device name)
// Outer map value: inner map FD (inner map: key: uint64, value: int32)
func FlushMapOfMaps(outerMap *ebpf.Map) error {
	var (
		prevKey [16]byte
		nextKey [16]byte
	)
	for {
		err := outerMap.NextKey(&prevKey, &nextKey)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			break
		} else if err != nil {
			return err
		}

		var innerMapFD int
		if err := outerMap.Lookup(&nextKey, &innerMapFD); err != nil {
			return err
		}

		innerMap, err := ebpf.NewMapFromFD(innerMapFD)
		if err != nil {
			return err
		}

		if err := FlushMapUint64(innerMap); err != nil {
			innerMap.Close()
			return err
		}
		innerMap.Close()

		if err := outerMap.Delete(&nextKey); err != nil {
			return err
		}
		prevKey = nextKey
	}
	return nil
}
