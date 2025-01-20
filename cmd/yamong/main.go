package main

import (
    "context"
    "flag"
    "log"
    "os"
    "os/signal"
    "sync"
    golangSyscall "syscall"

    "github.com/cilium/ebpf/link"
    ciliumRingbuf "github.com/cilium/ebpf/ringbuf"
    "github.com/containerd/containerd"
    "k8s.io/client-go/kubernetes"
    "k8s.io/client-go/rest"

    // bpf2go + alias
    rawtp_bpf "github.com/bob-yamong/gomumu/pkg/bpfGo/rawtp"

    // 사용자 구현 패키지들
    "github.com/bob-yamong/gomumu/pkg/event"
    "github.com/bob-yamong/gomumu/pkg/policy"
    ringbuf2 "github.com/bob-yamong/gomumu/pkg/ringbuf"
    yamongSyscall "github.com/bob-yamong/gomumu/pkg/syscall"
)

var (
    policyFile = flag.String("policy", "./policy/policy.yaml", "Path to policy.yaml")
    nodeName   = flag.String("nodeName", "", "Kubernetes node name")
    cgroupPath = flag.String("cgroupPath", "/sys/fs/cgroup", "Cgroup base path")
    logFileDir = flag.String("logFilePath", "./logs", "Log directory base path")
)

func main() {
    flag.Parse()

    // NODE_NAME 환경변수로 nodeName 설정
    nodeNameEnv := os.Getenv("NODE_NAME")
    if nodeNameEnv != "" {
        *nodeName = nodeNameEnv
    }
    if *nodeName == "" {
        log.Fatalf("Error: --nodeName is required or set NODE_NAME env")
    }

    // 로그 디렉토리 생성
    if err := os.MkdirAll(*logFileDir, 0755); err != nil {
        log.Fatalf("failed to create log dir: %v", err)
    }

    // 1) Kubernetes client-go InClusterConfig
    cfg, err := rest.InClusterConfig()
    if err != nil {
        log.Fatalf("InClusterConfig error: %v", err)
    }
    clientset, err := kubernetes.NewForConfig(cfg)
    if err != nil {
        log.Fatalf("NewForConfig error: %v", err)
    }

    // 2) Containerd client
    containerdClient, err := containerd.New("/run/containerd/containerd.sock")
    if err != nil {
        log.Fatalf("containerd.New error: %v", err)
    }
    defer containerdClient.Close()

    // 3) bpf2go로 생성된 eBPF 오브젝트 로드
    var objs rawtp_bpf.RawtpBpfObjects
    if err := rawtp_bpf.LoadRawtpBpfObjects(&objs, nil); err != nil {
        log.Fatalf("LoadRawtpBpfObjects: %v", err)
    }
    defer objs.Close()

    // 4) SyscallMap 초기화 (pkg/syscall)
    if objs.SyscallMap == nil {
        log.Printf("Warning: objs.SyscallMap is nil, cannot InitSyscallMap")
    } else {
        if err := yamongSyscall.InitSyscallMap(objs.SyscallMap); err != nil {
            log.Printf("InitSyscallMap error: %v", err)
        }
    }

    // 5) Tracepoint attach (raw_syscalls / sys_enter)
    if objs.SysEnter == nil {
        log.Fatalf("objs.SysEnter is nil, cannot attach tracepoint")
    }
    tp, err := link.Tracepoint("raw_syscalls", "sys_enter", objs.SysEnter, nil)
    if err != nil {
        log.Fatalf("AttachTracepoint sys_enter: %v", err)
    }
    defer tp.Close()

    // 6) 링버퍼 열기 (objs.Events1)
    if objs.Events1 == nil {
        log.Fatalf("objs.Events1 is nil, cannot open ring buffer")
    }
    rb, err := ciliumRingbuf.NewReader(objs.Events1)
    if err != nil {
        log.Fatalf("NewRingBuffer: %v", err)
    }
    defer rb.Close()

    // 7) EventLogger
    evtLogger, err := event.NewEventLogger(100000, *logFileDir)
    if err != nil {
        log.Fatalf("NewEventLogger: %v", err)
    }
    defer evtLogger.Close()

    // 8) Goroutines
    ctx, cancel := context.WithCancel(context.Background())
    var wg sync.WaitGroup

    // ringbuf 소비 goroutine
    wg.Add(1)
    go func() {
        defer wg.Done()
        ringbuf2.ConsumeRingbuf(ctx, &wg, rb, evtLogger)
    }()

    // policy 파일 watch goroutine
    wg.Add(1)
    go policy.WatchPolicyFile(
        ctx, &wg,
        *policyFile,
        clientset,
        containerdClient,
        *nodeName,
        *cgroupPath,
        &objs,
    )

    // 초기 policy 적용
    if err := policy.UpdatePolicy(
        ctx,
        *policyFile,
        clientset,
        containerdClient,
        *nodeName,
        *cgroupPath,
        &objs,
    ); err != nil {
        log.Printf("Initial UpdatePolicy error: %v", err)
    }

    // 종료 시그널 대기
    sigCh := make(chan os.Signal, 1)
    signal.Notify(sigCh, golangSyscall.SIGINT, golangSyscall.SIGTERM)
    <-sigCh
    log.Println("Shutting down...")

    cancel()
    rb.Close() // ringbuffer 닫으면 ringbuf.Read()에서 os.ErrClosed 발생
    wg.Wait()

    log.Println("Done.")
}
