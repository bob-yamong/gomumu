package policy

import (
    "context"
    "log"
    "sync"

    "github.com/fsnotify/fsnotify"

    "github.com/containerd/containerd"
    "k8s.io/client-go/kubernetes"

    rawtp_bpf "github.com/bob-yamong/gomumu/pkg/bpfGo/rawtp"
)

// WatchPolicyFile: fsnotify로 policy.yaml 변경을 감지하여 UpdatePolicy 재호출
func WatchPolicyFile(
    ctx context.Context,
    wg *sync.WaitGroup,
    path string,
    clientset *kubernetes.Clientset,
    containerdClient *containerd.Client,
    nodeName string,
    cgroupPath string,
    objs *rawtp_bpf.RawtpBpfObjects,
) {
    defer wg.Done()

    watcher, err := fsnotify.NewWatcher()
    if err != nil {
        log.Printf("fsnotify.NewWatcher error: %v", err)
        return
    }
    defer watcher.Close()

    // 변경을 감시할 파일(예: ./policy/policy.yaml) 등록
    if err := watcher.Add(path); err != nil {
        log.Printf("fsnotify add %s: %v", path, err)
        return
    }

    for {
        select {
        case <-ctx.Done():
            // 컨텍스트 취소 시 바로 종료
            return

        case evt := <-watcher.Events:
            // 파일이 쓰이거나(Write) 새로 만들어졌을(Create) 때
            if evt.Op&(fsnotify.Write|fsnotify.Create) != 0 {
                log.Printf("policy file changed: %s -> reloading...", evt.Name)
                UpdatePolicy(ctx, evt.Name, clientset, containerdClient, nodeName, cgroupPath, objs)
            }

        case err := <-watcher.Errors:
            // fsnotify Watcher 자체 오류
            log.Printf("fsnotify error: %v", err)
        }
    }
}
