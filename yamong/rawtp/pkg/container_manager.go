// pkg/container_manager.go
package pkg

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"

	// "strconv"
	"strings"
	"syscall"

	"github.com/containerd/containerd"
	"github.com/containerd/containerd/namespaces"

	// "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

type ContainerInfo struct {
	ID          string
	Name        string
	Pid         uint32
	CgroupId    uint64
	RawTpPolicy bool
}

// GetContainerInfosOnNode:
//  1. Pod 목록(nodeName=...) 가져오기
//  2. containerStatuses에서 "containerd://<id>" 추출
//  3. containerd 클라이언트로 PID
//  4. /proc/<pid>/cgroup → st_ino
func GetContainerInfosOnNode(
	ctx context.Context,
	clientset *kubernetes.Clientset,
	ctrdClient *containerd.Client,
	nodeName string,
	patterns []string,
	cgroupBasePath string,
) ([]ContainerInfo, error) {

	pods, err := clientset.CoreV1().Pods("").List(ctx, metav1.ListOptions{
		FieldSelector: "spec.nodeName=" + nodeName,
	})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}

	var results []ContainerInfo

	for _, pod := range pods.Items {
		podFullName := fmt.Sprintf("%s/%s", pod.Namespace, pod.Name)

		statuses := append(pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses...)
		for _, cs := range statuses {
			ctrID := parseContainerdID(cs.ContainerID)
			if ctrID == "" {
				continue
			}
			containerName := cs.Name
			// 간단히: patterns를 `podFullName:containerName` 문자열과 매칭
			matched := matchPatterns(fmt.Sprintf("%s:%s", podFullName, containerName), patterns)
			if !matched {
				continue
			}

			pid, err := getPidFromContainerd(ctx, ctrdClient, ctrID)
			if err != nil {
				log.Printf("getPidFromContainerd(%s) err: %v", ctrID, err)
				continue
			}
			if pid == 0 {
				continue
			}

			cgIno, err := getCgroupInodeFromPid(pid, cgroupBasePath)
			if err != nil {
				log.Printf("getCgroupInodeFromPid(%d) err: %v", pid, err)
				continue
			}

			cinfo := ContainerInfo{
				ID:          ctrID,
				Name:        fmt.Sprintf("%s:%s", podFullName, containerName),
				Pid:         pid,
				CgroupId:    cgIno,
				RawTpPolicy: true,
			}
			results = append(results, cinfo)
		}
	}

	return results, nil
}

func parseContainerdID(s string) string {
	const prefix = "containerd://"
	if strings.HasPrefix(s, prefix) {
		return strings.TrimPrefix(s, prefix)
	}
	return ""
}

func matchPatterns(str string, patterns []string) bool {
	for _, p := range patterns {
		// 매우 단순히 포함 여부 or 정규식 등
		if strings.Contains(str, p) {
			return true
		}
	}
	return false
}

// containerd에서 PID 얻기
func getPidFromContainerd(ctx context.Context, client *containerd.Client, ctrID string) (uint32, error) {
	ctx = namespaces.WithNamespace(ctx, "k8s.io") // 보통 "k8s.io"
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
	pid := task.Pid()
	return uint32(pid), nil
}

// PID → /proc/<pid>/cgroup → cgroup inode
func getCgroupInodeFromPid(pid uint32, cgroupBase string) (uint64, error) {
	cgPath, err := parseCgroupFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return 0, err
	}
	if cgPath == "" {
		return 0, fmt.Errorf("empty cgroup path")
	}
	full := filepath.Join(cgroupBase, cgPath)
	var st syscall.Stat_t
	if err := syscall.Stat(full, &st); err != nil {
		return 0, err
	}
	return st.Ino, nil
}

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
	return "", nil
}
