package container

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"log"
	"path/filepath"
	"strings"
	"syscall"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/dynamic/dynamiclister"
	"k8s.io/client-go/tools/cache"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/bob-yamong/gomumu/yamong/common"
	"github.com/containerd/containerd"
	"github.com/containerd/containerd/namespaces"
)

type PodDetailLister struct {
	nodeName string
	lister   dynamiclister.Lister
	informer cache.SharedIndexInformer
	stopCh   chan struct{}
	client   *containerd.Client
}

func NewPodDetailLister(dynClient dynamic.Interface, nodeName string) (*PodDetailLister, error) {
	gvr := schema.GroupVersionResource{
		Group:    "watch.yamong.com",
		Version:  "v1alpha1",
		Resource: "poddetails",
	}

	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(dynClient, 0, "", nil)
	informer := factory.ForResource(gvr).Informer()
	lister := dynamiclister.New(informer.GetIndexer(), gvr)

	// containerd 클라이언트 초기화
	containerdClient, err := containerd.New("/run/containerd/containerd.sock")
	if err != nil {
		return nil, fmt.Errorf("failed to create containerd client: %v", err)
	}

	return &PodDetailLister{
		nodeName: nodeName,
		lister:   lister,
		informer: informer,
		stopCh:   make(chan struct{}),
		client:   containerdClient,
	}, nil
}

func (l *PodDetailLister) Start(ctx context.Context) error {
	go l.informer.Run(l.stopCh)
	if !cache.WaitForCacheSync(ctx.Done(), l.informer.HasSynced) {
		return fmt.Errorf("failed to sync cache")
	}
	return nil
}

func (l *PodDetailLister) Stop() {
	close(l.stopCh)
	if l.client != nil {
		l.client.Close()
	}
}

func (l *PodDetailLister) updateContainerInfo(ctx context.Context, container *common.ContainerInfo) error {
	log.Printf("Updating container info for: %s", container.ContainerName)
	
	// ContainerID에서 containerd ID 추출
	ctrID := parseContainerdID(container.ContainerID)
	if ctrID == "" {
		return fmt.Errorf("invalid container ID format: %s", container.ContainerID)
	}
	log.Printf("  Parsed containerd ID: %s", ctrID)

	// containerd에서 PID 가져오기
	pid, err := getPidFromContainerd(ctx, l.client, ctrID)
	if err != nil {
		return fmt.Errorf("failed to get PID: %v", err)
	}
	log.Printf("  Got PID: %d", pid)

	// PID namespace 읽기
	pidNsPath := fmt.Sprintf("/proc/%d/ns/pid", pid)
	pidNs, err := os.Readlink(pidNsPath)
	if err != nil {
		log.Printf("  Failed to read PID namespace at %s: %v", pidNsPath, err)
		return fmt.Errorf("failed to read PID namespace: %v", err)
	}
	container.PIDNamespace = pidNs
	log.Printf("  Got PID namespace: %s", pidNs)

	// Mount namespace 읽기
	mntNsPath := fmt.Sprintf("/proc/%d/ns/mnt", pid)
	mntNs, err := os.Readlink(mntNsPath)
	if err != nil {
		log.Printf("  Failed to read mount namespace at %s: %v", mntNsPath, err)
		return fmt.Errorf("failed to read mount namespace: %v", err)
	}
	container.MountNamespace = mntNs
	log.Printf("  Got mount namespace: %s", mntNs)

	// Cgroup ID 가져오기
	cgroupInode, err := getCgroupInodeFromPid(pid, "/sys/fs/cgroup", "/proc")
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

func (l *PodDetailLister) Informer() cache.SharedIndexInformer {
	return l.informer
}

// containerd ID 추출 함수
func parseContainerdID(s string) string {
	const prefix = "containerd://"
	if strings.HasPrefix(s, prefix) {
		return strings.TrimPrefix(s, prefix)
	}
	return ""
}

// containerd에서 PID 가져오는 함수
func getPidFromContainerd(ctx context.Context, client *containerd.Client, ctrID string) (uint32, error) {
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

// cgroup 파일 파싱 함수
func parseCgroupFile(path string) (string, error) {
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

// PID로부터 cgroup inode 가져오는 함수
func getCgroupInodeFromPid(pid uint32, cgroupBase string, procBase string) (uint64, error) {
	procCgroupPath := filepath.Join(procBase, fmt.Sprintf("%d", pid), "cgroup")
	log.Printf("Reading cgroup file from: %s", procCgroupPath)

	cgPath, err := parseCgroupFile(procCgroupPath)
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