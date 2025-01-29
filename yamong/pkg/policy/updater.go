package policy

import (
	"context"
	"fmt"
	"log"
	"regexp"

	"github.com/containerd/containerd"
	"k8s.io/client-go/kubernetes"

	// bpf2go에서 생성된 타입 + alias를 제공하는 패키지
	"github.com/bob-yamong/gomumu/yamong/pkg/eBPF"

	// 동일 프로젝트 내에서 컨테이너 정보 획득 로직
	"github.com/bob-yamong/gomumu/yamong/pkg/container"
)

// UpdatePolicy: policy.yaml → raw_tp_policy 컨테이너를 찾아 → PID/cgroupId → BPF map 업데이트
func UpdatePolicy(
	ctx context.Context,
	policyFile string,
	clientset *kubernetes.Clientset,
	ctrd *containerd.Client,
	nodeName string,
	cgroupPath string,
	procPath string,
	mgr *eBPF.TracepointManager,
) error {

	// 1) policy.yaml 로드
	pol, err := LoadYamlPolicy(policyFile)
	if err != nil {
		return fmt.Errorf("LoadYamlPolicy: %w", err)
	}

	if err := ValidatePolicy(pol); err != nil {
		return fmt.Errorf("invalid policy: %w", err)
	}

	// 2) RawTpPolicy == true 인 컨테이너 이름 패턴만 수집
	var patterns []string
	for _, c := range pol.Containers {
		if c.RawTpPolicy {
			patterns = append(patterns, c.ContainerName)
		}
	}

	// 3) containerd 통해 PID, cgroupId 조회
	containers, err := container.GetContainerInfosOnNode(
		ctx, clientset, ctrd, nodeName, patterns, cgroupPath, procPath,
	)
	if err != nil {
		return fmt.Errorf("GetContainerInfosOnNode: %w", err)
	}

	// 4) 기존 map 정리 (ContainerPids, ContainerCgroupId 모두 비움)
	if err := FlushMonitoringMaps(mgr); err != nil {
		log.Printf("FlushMonitoringMaps error: %v", err)
	}

	// 5) 새 컨테이너들을 BPF map에 삽입
	for _, cinfo := range containers {
		pidKey := cinfo.Pid
		pidVal := uint32(1)
		if err := mgr.Objs().Pid.Put(pidKey, pidVal); err != nil {
			log.Printf("ContainerPids.Put error: %v", err)
		}

		cgKey := cinfo.CgroupId
		cgVal := uint64(1)
		if err := mgr.Objs().CgroupID.Put(cgKey, cgVal); err != nil {
			log.Printf("ContainerCgroupId.Put error: %v", err)
		}

		log.Printf("Monitor container: ID=%s Name=%s pid=%d cgroupIno=%d",
			cinfo.ID, cinfo.Name, cinfo.Pid, cinfo.CgroupId)
	}
	return nil
}

func ValidatePolicy(pol *YamlPolicy) error {
	for _, c := range pol.Containers {
		if _, err := regexp.Compile(c.ContainerName); err != nil {
			return fmt.Errorf("invalid container_name pattern %s: %w",
				c.ContainerName, err)
		}
	}
	return nil
}
