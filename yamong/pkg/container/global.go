package container

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/cache"

	"github.com/bob-yamong/gomumu/yamong/common"
	"github.com/containerd/containerd"
	"github.com/containerd/containerd/namespaces"

	"github.com/cilium/ebpf"
)

var (
	globalLister *PodDetailLister
	once         sync.Once
)

func GetGlobalLister() *PodDetailLister {
	return globalLister
}

func SetGlobalLister(lister *PodDetailLister) {
	once.Do(func() {
		globalLister = lister
	})
}

func GetGlobalInformer() cache.SharedIndexInformer {
	if globalLister == nil {
		return nil
	}
	return globalLister.Informer()
}

//====================================================================================

var (
	monitoredDevicesMap  *ebpf.Map
	monitoredDevicesOnce sync.Once
)

// SetMonitoredDevicesMap: main.go 등에서 한 번만 세팅
func SetMonitoredDevicesMap(m *ebpf.Map) {
	monitoredDevicesOnce.Do(func() {
		monitoredDevicesMap = m
	})
}

// GetMonitoredDevicesMap: 다른 패키지에서 map 핸들을 가져옴
func GetMonitoredDevicesMap() *ebpf.Map {
	return monitoredDevicesMap
}

//====================================================================================

func (l *PodDetailLister) updateContainerInfo(ctx context.Context, container *common.ContainerInfo) error {
	log.Printf("Updating container info for: %s", container.ContainerName)

	// ContainerID에서 containerd ID 추출
	ctrID := ParseContainerdID(container.ContainerID)
	if ctrID == "" {
		return fmt.Errorf("invalid container ID format: %s", container.ContainerID)
	}
	log.Printf("  Parsed containerd ID: %s", ctrID)

	// containerd에서 PID 가져오기
	pid, err := GetPidFromContainerd(ctx, l.client, ctrID)
	if err != nil {
		return fmt.Errorf("failed to get PID: %v", err)
	}
	log.Printf("  Got PID: %d", pid)

	// PID namespace 읽기
	// pidNsPath := fmt.Sprintf("/host/proc/%d/ns/pid", pid)
	pidNsPath := fmt.Sprintf("/proc/%d/ns/pid", pid)
	pidNs, err := os.Readlink(pidNsPath)
	if err != nil {
		log.Printf("  Failed to read PID namespace at %s: %v", pidNsPath, err)
		return fmt.Errorf("failed to read PID namespace: %v", err)
	}
	container.PIDNamespace = pidNs
	log.Printf("  Got PID namespace: %s", pidNs)

	// Mount namespace 읽기
	// mntNsPath := fmt.Sprintf("/host/proc/%d/ns/mnt", pid)
	mntNsPath := fmt.Sprintf("/proc/%d/ns/mnt", pid)
	mntNs, err := os.Readlink(mntNsPath)
	if err != nil {
		log.Printf("  Failed to read mount namespace at %s: %v", mntNsPath, err)
		return fmt.Errorf("failed to read mount namespace: %v", err)
	}
	container.MountNamespace = mntNs
	log.Printf("  Got mount namespace: %s", mntNs)

	// Cgroup ID 가져오기
	// cgroupInode, err := GetCgroupInodeFromPid(pid, "/host/sys/fs/cgroup", "/host/proc")
	cgroupInode, err := GetCgroupInodeFromPid(pid, "/sys/fs/cgroup", "/proc")
	if err != nil {
		log.Printf("  Failed to get cgroup ID: %v", err)
		return fmt.Errorf("failed to get cgroup ID: %v", err)
	}
	container.CgroupID = fmt.Sprintf("%d", cgroupInode)
	log.Printf("  Got cgroup ID: %s", container.CgroupID)

	return nil
}

func (l *PodDetailLister) GetPodDetails() ([]*common.PodDetail, error) {
	unstructuredList, err := l.lister.List(labels.Everything())
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	var results []*common.PodDetail
	for _, obj := range unstructuredList {
		podDetail := &common.PodDetail{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, podDetail); err != nil {
			continue
		}

		// 현재 노드의 PodDetail만 필터링
		if podDetail.Spec.NodeName == l.nodeName {
			// 각 컨테이너의 정보 업데이트
			for i := range podDetail.Spec.Containers {
				if err := l.updateContainerInfo(ctx, &podDetail.Spec.Containers[i]); err != nil {
					log.Printf("Failed to update container info: %v", err)
					continue
				}
			}
			results = append(results, podDetail)
		}
	}
	return results, nil
}

func (l *PodDetailLister) GetPodDetailByPodName(podName string) ([]*common.PodDetail, error) {
	allPods, err := l.GetPodDetails()
	if err != nil {
		return nil, err
	}

	var results []*common.PodDetail
	for _, pd := range allPods {
		if pd.Spec.PodName == podName {
			results = append(results, pd)
		}
	}
	return results, nil
}

func (l *PodDetailLister) GetPodDetailByPodNameAndNamespace(podName, namespace string) ([]*common.PodDetail, error) {
	allPods, err := l.GetPodDetails()
	if err != nil {
		return nil, err
	}

	var results []*common.PodDetail
	for _, pd := range allPods {
		if pd.Spec.PodName == podName && pd.Spec.Namespace == namespace {
			results = append(results, pd)
		}
	}
	return results, nil
}

func (l *PodDetailLister) GetPodDetailByPodNameAndLabel(podName string, labels map[string]string) ([]*common.PodDetail, error) {
	allPods, err := l.GetPodDetails()
	if err != nil {
		return nil, err
	}

	var results []*common.PodDetail
	for _, pd := range allPods {
		if pd.Spec.PodName == podName {
			labelsMatch := true
			for k, v := range labels {
				if pdValue, exists := pd.Spec.Labels[k]; !exists || pdValue != v {
					labelsMatch = false
					break
				}
			}
			if labelsMatch {
				results = append(results, pd)
			}
		}
	}
	return results, nil
}

func (l *PodDetailLister) GetPodDetailByPodNameAndNamespaceAndLabel(podName, namespace string, labels map[string]string) ([]*common.PodDetail, error) {
	allPods, err := l.GetPodDetails()
	if err != nil {
		return nil, err
	}

	var results []*common.PodDetail
	for _, pd := range allPods {
		if pd.Spec.PodName == podName && pd.Spec.Namespace == namespace {
			labelsMatch := true
			for k, v := range labels {
				if pdValue, exists := pd.Spec.Labels[k]; !exists || pdValue != v {
					labelsMatch = false
					break
				}
			}
			if labelsMatch {
				results = append(results, pd)
			}
		}
	}
	return results, nil
}

// ParseContainerdID extracts containerd ID from container ID string
func ParseContainerdID(s string) string {
	// containerd:// 접두사가 있으면 제거
	const prefix = "containerd://"
	if strings.HasPrefix(s, prefix) {
		return strings.TrimPrefix(s, prefix)
	}
	// 접두사가 없으면 원래 문자열 반환
	return s
}

// GetPidFromContainerd retrieves PID from containerd
func GetPidFromContainerd(ctx context.Context, client *containerd.Client, ctrID string) (uint32, error) {
	ctx = namespaces.WithNamespace(ctx, "k8s.io") // kubernetes의 기본 네임스페이스
	container, err := client.LoadContainer(ctx, ctrID)
	if err != nil {
		return 0, err
	}
	task, err := container.Task(ctx, nil)
	if err != nil {
		return 0, err
	}
	status, err := task.Status(ctx)
	if err != nil {
		return 0, err
	}
	if status.Status != containerd.Running {
		return 0, fmt.Errorf("container not running: %s", status.Status)
	}
	return uint32(task.Pid()), nil
}

// ParseCgroupFile parses cgroup file content
func ParseCgroupFile(path string) (string, error) {
	// 디렉토리 트래버설 공격방지지
	cleanPath := filepath.Clean(path)
	if strings.Contains(cleanPath, "..") {
		return "", fmt.Errorf("invalid file path: %s", cleanPath)
	}

	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		parts := strings.SplitN(line, ":", 3)
		if len(parts) < 3 {
			continue
		}
		if parts[2] != "" {
			return parts[2], nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", nil
}

// GetCgroupInodeFromPid retrieves cgroup inode from PID
func GetCgroupInodeFromPid(pid uint32, cgroupBase string, procBase string) (uint64, error) {
	procCgroupPath := filepath.Join(procBase, fmt.Sprintf("%d", pid), "cgroup")
	log.Printf("Reading cgroup file from: %s", procCgroupPath)

	cgPath, err := ParseCgroupFile(procCgroupPath)
	if err != nil {
		return 0, fmt.Errorf("failed to parse cgroup file: %w", err)
	}
	if cgPath == "" {
		return 0, fmt.Errorf("empty cgroup path")
	}

	fullCgroupPath := filepath.Join(cgroupBase, cgPath)
	log.Printf("Checking cgroup path: %s", fullCgroupPath)

	var st syscall.Stat_t
	if err := syscall.Stat(fullCgroupPath, &st); err != nil {
		return 0, fmt.Errorf("failed to stat cgroup path: %w", err)
	}

	return st.Ino, nil
}

// GetNamespaceIDs retrieves PID and Mount namespace IDs from a process
func GetNamespaceIDs(pid uint32) (uint32, uint32, error) {
	// Read PID namespace ID
	pidNsPath := fmt.Sprintf("/proc/%d/ns/pid", pid)
	pidNs, err := os.Readlink(pidNsPath)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to read PID namespace: %v", err)
	}
	pidNsID := parseNamespaceID(pidNs)

	// Read Mount namespace ID
	mntNsPath := fmt.Sprintf("/proc/%d/ns/mnt", pid)
	mntNs, err := os.Readlink(mntNsPath)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to read Mount namespace: %v", err)
	}
	mntNsID := parseNamespaceID(mntNs)

	return pidNsID, mntNsID, nil
}

func parseNamespaceID(ns string) uint32 {
	// Format is "namespace:[4026531840]"
	parts := strings.Split(ns, "[")
	if len(parts) != 2 {
		return 0
	}
	idStr := strings.TrimRight(parts[1], "]")
	id, _ := strconv.ParseUint(idStr, 10, 32)
	return uint32(id)
}
