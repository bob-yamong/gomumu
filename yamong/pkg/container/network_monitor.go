package container

import (
    "context"
    "fmt"
    "log"
    "os/exec"
    "strings"

    "github.com/cilium/ebpf"
)

// getVethNameForIP는 podIP를 기반으로 호스트 인터페이스 이름을 찾습니다.
func getVethNameForIP(podIP string) (string, error) {
    cmd := exec.Command("ip", "addr", "show")
    output, err := cmd.CombinedOutput()
    if err != nil {
        return "", fmt.Errorf("ip addr show 실행 실패: %v", err)
    }

    lines := strings.Split(string(output), "\n")
    for i, line := range lines {
        if strings.Contains(line, ":") {
            parts := strings.Fields(line)
            if len(parts) >= 2 {
                interfaceName := parts[1]
                // 다음 줄에서 inet을 찾아 podIP와 매칭
                for j := i + 1; j < len(lines); j++ {
                    if strings.Contains(lines[j], "inet") {
                        parts := strings.Fields(lines[j])
                        if len(parts) >= 2 && parts[1] == podIP {
                            return interfaceName, nil
                        }
                    } else if strings.Contains(lines[j], ":") {
                        break
                    }
                }
            }
        }
    }
    return "", fmt.Errorf("IP %s에 대한 인터페이스를 찾지 못했습니다", podIP)
}

// updateNetworkMap은 현재 노드의 모든 파드의 veth 이름을 찾아 eBPF 맵을 업데이트합니다.
func updateNetworkMap(ctx context.Context, lister *PodDetailLister, monitoredDevicesMap *ebpf.Map) error {
    // 맵 초기화
    err := monitoredDevicesMap.DeleteAll()
    if err != nil {
        return fmt.Errorf("eBPF 맵 초기화 실패: %v", err)
    }

    pods, err := lister.GetPodDetails()
    if err != nil {
        return fmt.Errorf("파드 세부 정보를 가져오지 못했습니다: %v", err)
    }

    for _, pod := range pods {
        vethName, err := getVethNameForIP(pod.Spec.PodIP)
        if err != nil {
            log.Printf("%s 파드의 veth 이름을 가져오지 못했습니다: %v", pod.Spec.PodName, err)
            continue
        }
        err = monitoredDevicesMap.Set([]byte(vethName), []byte{1})
        if err != nil {
            log.Printf("%s 파드의 모니터링 디바이스 설정 실패: %v", pod.Spec.PodName, err)
            continue
        }
        log.Printf("%s 파드의 veth 이름 %s을 monitored_devices 맵에 추가했습니다", pod.Spec.PodName, vethName)
    }
    return nil
}