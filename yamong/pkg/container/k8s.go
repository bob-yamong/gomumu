package container

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/containerd/containerd"
	"github.com/containerd/containerd/namespaces"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// ContainerInfo: 컨테이너 정보를 저장하기 위한 구조체
type ContainerInfo struct {
	ID          string
	Name        string
	Pid         uint32
	CgroupId    uint64
	RawTpPolicy bool // 정책 변경에 따른 수정 필요
}

// GetContainerInfosOnNode:
//  1. Pod 목록(nodeName=...) 가져오기
//  2. containerStatuses에서 "containerd://<id>" 추출
//  3. containerd 클라이언트로 PID 조회
//  4. /proc/<pid>/cgroup → st_ino 값 추출 (cgroup inode)
func GetContainerInfosOnNode(
	ctx context.Context,
	clientset *kubernetes.Clientset,
	ctrdClient *containerd.Client,
	nodeName string,
	patterns []string,
	cgroupBasePath string,
	procBasePath string,
) ([]ContainerInfo, error) {

	// 노드명으로 필터링하여 Pod 목록 조회
	pods, err := clientset.CoreV1().Pods("").List(ctx, metav1.ListOptions{
		FieldSelector: "spec.nodeName=" + nodeName,
	})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}

	var results []ContainerInfo

	// 각 Pod에 대해
	for _, pod := range pods.Items {
		podFullName := fmt.Sprintf("%s/%s", pod.Namespace, pod.Name)
		log.Printf("Processing pod: %s", podFullName)

		statuses := append(pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses...)
		for _, cs := range statuses {
			ctrID := parseContainerdID(cs.ContainerID)
			if ctrID == "" {
				continue
			}
			containerName := cs.Name
			fullName := fmt.Sprintf("%s:%s", podFullName, containerName)

			// patterns와 매칭 여부 확인
			matched := matchPatterns(fullName, patterns)
			log.Printf("Container %s match result: %v", fullName, matched)

			if !matched {
				continue
			}

			// containerd에서 PID 가져오기
			pid, err := getPidFromContainerd(ctx, ctrdClient, ctrID)
			if err != nil {
				log.Printf("getPidFromContainerd(%s) err: %v", ctrID, err)
				continue
			}
			if pid == 0 {
				continue
			}

			// PID → cgroup inode
			cgIno, err := getCgroupInodeFromPid(pid, cgroupBasePath, procBasePath)
			if err != nil {
				log.Printf("getCgroupInodeFromPid(%d) err: %v", pid, err)
				continue
			}

			// 결과에 추가
			cinfo := ContainerInfo{
				ID:          ctrID,
				Name:        fmt.Sprintf("%s:%s", podFullName, containerName),
				Pid:         pid,
				CgroupId:    cgIno,
				RawTpPolicy: true,
			}
			results = append(results, cinfo)

			log.Printf("Monitoring container: ID=%s Name=%s pid=%d cgroupIno=%d",
				cinfo.ID, cinfo.Name, cinfo.Pid, cinfo.CgroupId)
		}
	}

	return results, nil
}

// parseContainerdID: "containerd://<id>" 문자열에서 <id>만 추출
func parseContainerdID(s string) string {
	const prefix = "containerd://"
	if strings.HasPrefix(s, prefix) {
		return strings.TrimPrefix(s, prefix)
	}
	return ""
}

// matchPatterns: 문자열이 패턴 목록 중 하나라도 포함하는지 간단 확인
// (정규식을 사용하려면 strings.Contains 대신 regexp 사용)
func matchPatterns(str string, patterns []string) bool {
	for _, p := range patterns {
		matched, err := regexp.MatchString(p, str)
		if err != nil {
			log.Printf("Invalid pattern %s: %v", p, err)
			continue
		}
		if matched {
			return true
		}
	}
	return false
}

// getPidFromContainerd: containerd.Client로 컨테이너를 로드하여 PID를 가져옴
func getPidFromContainerd(ctx context.Context, client *containerd.Client, ctrID string) (uint32, error) {
	ctx = namespaces.WithNamespace(ctx, "k8s.io") // 보통 "k8s.io" 네임스페이스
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

// getCgroupInodeFromPid: /proc/<pid>/cgroup → 실제 cgroup path → syscall.Stat
func getCgroupInodeFromPid(pid uint32, cgroupBase string, procBase string) (uint64, error) {
	// procBase가 이미 절대 경로이므로 추가로 "/"를 붙이지 않음
	procCgroupPath := filepath.Join(procBase, fmt.Sprintf("%d", pid), "cgroup")
	log.Printf("Reading cgroup file from: %s", procCgroupPath)

	cgPath, err := parseCgroupFile(procCgroupPath)
	if err != nil {
		return 0, fmt.Errorf("failed to parse cgroup file: %w", err)
	}
	if cgPath == "" {
		return 0, fmt.Errorf("empty cgroup path")
	}

	// cgroupBase도 이미 절대 경로이므로 추가로 "/"를 붙이지 않음
	fullCgroupPath := filepath.Join(cgroupBase, cgPath)
	log.Printf("Checking cgroup path: %s", fullCgroupPath)

	var st syscall.Stat_t
	if err := syscall.Stat(fullCgroupPath, &st); err != nil {
		return 0, fmt.Errorf("failed to stat cgroup path: %w", err)
	}

	return st.Ino, nil
}

// parseCgroupFile: /proc/<pid>/cgroup 파일을 읽어 cgroup 경로 파싱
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
