package container

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"strings"

	"github.com/bob-yamong/gomumu/yamong/pkg/util"
	"github.com/cilium/ebpf"
)

const IFNAMSIZ = 16

func getVethNameForIP(podIP string) (string, error) {
	cmd := exec.Command("ip", "route", "get", podIP)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ip route get %s failed: %v", podIP, err)
	}

	lines := strings.Fields(string(output))
	for i, line := range lines {
		if line == "dev" {
			if i+1 < len(lines) {
				return lines[i+1], nil
			}
		}
	}
	return "", fmt.Errorf("interface for IP %s not found", podIP)
}

// UpdateMonitoredDevicesMap는 monitored_devices 맵을 전부 비우고 최신 veth 목록을 등록합니다.
func UpdateMonitoredDevicesMap(ctx context.Context, lister *PodDetailLister, monitoredDevicesMap *ebpf.Map) error {
	// 1 맵 전체 삭제: FlushMapIFNAMSIZ() 사용
	if err := util.FlushMapIFNAMSIZ(monitoredDevicesMap); err != nil {
		return fmt.Errorf("failed to clear monitored_devices map: %v", err)
	}

	// 2 모든 파드 정보 가져오기
	pods, err := lister.GetPodDetails()
	if err != nil {
		return fmt.Errorf("failed to get pod details: %v", err)
	}

	// 3 각 파드의 IP로 veth 이름 추출 후 맵에 등록
	for _, pod := range pods {
		vethName, err := getVethNameForIP(pod.Spec.PodIP)
		if err != nil {
			log.Printf("[monitored_devices] Skip pod %s: getVethNameForIP failed: %v",
				pod.Spec.PodName, err)
			continue
		}
		if vethName == "" {
			continue
		}

		// key: IFNAMSIZ(16)바이트 크기의 바이트 슬라이스
		key := make([]byte, IFNAMSIZ)
		copy(key, vethName)

		// value: 단순 존재 표기용으로 1 (int32)
		var val int32 = 1

		if err := monitoredDevicesMap.Update(key, val, 0); err != nil {
			log.Printf("[monitored_devices] Failed to insert veth=%s: %v", vethName, err)
			continue
		}
		log.Printf("[monitored_devices] Added veth=%s to monitored_devices map", vethName)
	}

	return nil
}
