package container

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"os/exec"
	"strconv"
	"strings"

	"github.com/bob-yamong/gomumu/yamong/pkg/util"
	"github.com/cilium/ebpf"
)

const IFNAMSIZ = 16

// getVethNameForIP: podIP를 통해 veth 인터페이스 이름을 가져옵니다.
func getVethNameForIP(podIP string) (string, error) {
	cmd := exec.Command("ip", "route", "get", podIP)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ip route get %s failed: %v", podIP, err)
	}
	fields := strings.Fields(string(output))
	for i, field := range fields {
		if field == "dev" && i+1 < len(fields) {
			return fields[i+1], nil
		}
	}
	return "", fmt.Errorf("interface for IP %s not found", podIP)
}

// UpdateMonitoredDevicesMap는 monitored_devices(outer map: map-in-map 구조)를 전부 플러시하고,
// 각 pod의 veth와 해당 pod 내 모든 컨테이너의 cgroupID를 inner map에 등록합니다.
func UpdateMonitoredDevicesMap(ctx context.Context, lister *PodDetailLister, monitoredDevicesMap *ebpf.Map) error {
	// map-in-map 전체 플러시
	if err := util.FlushMapOfMaps(monitoredDevicesMap); err != nil {
		return fmt.Errorf("failed to clear monitored_devices map: %v", err)
	}

	// 모든 파드 정보 가져오기
	pods, err := lister.GetPodDetails()
	if err != nil {
		return fmt.Errorf("failed to get pod details: %v", err)
	}

	// 각 파드에 대해
	for _, pod := range pods {
		vethName, err := getVethNameForIP(pod.Spec.PodIP)
		if err != nil {
			log.Printf("[monitored_devices] Skip pod %s: getVethNameForIP failed: %v", pod.Spec.PodName, err)
			continue
		}
		if vethName == "" {
			continue
		}

		// outer key: [16]byte 배열로 veth 이름
		outerKey := make([]byte, IFNAMSIZ)
		copy(outerKey, vethName)

		// inner map 생성: key: uint64 (cgroupID), value: int32, 최대 64개 엔트리
		innerMapSpec := &ebpf.MapSpec{
			Type:       ebpf.Hash,
			KeySize:    8,
			ValueSize:  4,
			MaxEntries: 64,
		}
		innerMap, err := ebpf.NewMap(innerMapSpec)
		if err != nil {
			log.Printf("[monitored_devices] Failed to create inner map for veth %s: %v", vethName, err)
			continue
		}

		// 각 컨테이너에 대해 inner map 업데이트
		for _, container := range pod.Spec.Containers {
			cgStr := container.CgroupID
			cgID, err := strconv.ParseUint(cgStr, 10, 64)
			if err != nil {
				log.Printf("[monitored_devices] Skip container %s in pod %s: failed to parse cgroupID '%s': %v",
					container.ContainerName, pod.Spec.PodName, cgStr, err)
				continue
			}
			// inner key: 8바이트
			var keyBuf [8]byte
			binary.LittleEndian.PutUint64(keyBuf[:], cgID)
			var val uint32 = 1
			if err := innerMap.Update(keyBuf[:], val, 0); err != nil {
				log.Printf("[monitored_devices] Failed to insert cgroup %d for veth %s: %v", cgID, vethName, err)
				continue
			}
			log.Printf("[monitored_devices] Added container %s (cgroup %d) for veth %s", container.ContainerName, cgID, vethName)
		}

		// outer map에 inner map FD 등록
		fd := uint32(innerMap.FD()) // 명시적으로 uint32로 변환
		if err := monitoredDevicesMap.Update(outerKey, fd, 0); err != nil {
			log.Printf("[monitored_devices] Failed to update outer map for veth %s: %v", vethName, err)
			innerMap.Close()
			continue
		}
		log.Printf("[monitored_devices] Registered veth=%s with inner map", vethName)
		innerMap.Close() // FD는 outer map에 복사되었으므로 여기서 닫습니다.
	}
	return nil
}
