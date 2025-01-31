package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"
    "context"

    "k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	"github.com/bob-yamong/gomumu/yamong/pkg/eBPF"
	"github.com/bob-yamong/gomumu/yamong/pkg/ringbuf/aggregator"
	"github.com/bob-yamong/gomumu/yamong/pkg/syscalls"
	"github.com/bob-yamong/gomumu/yamong/pkg/container"
	"github.com/bob-yamong/gomumu/yamong/pkg/policy"
)

func main() {

    // 클라이언트 설정
	config, err := rest.InClusterConfig()
	if err != nil {
		panic(err)
	}
    dynClient, err := dynamic.NewForConfig(config)
	if err != nil {
		panic(err)
	}

	nodeName := os.Getenv("NODE_NAME")
    log.Printf("Current NODE_NAME: %s\n", nodeName)  // 노드 이름 출력
    

    // BPF 프로그램 로드 & attach
    mgr, err := eBPF.NewTracepointManager("/app/pkg/eBPF/build/tracepoint.bpf.o")
    if err != nil {
        log.Fatalf("Failed to create TracepointManager: %v", err)
    }
    defer mgr.Close()

    // syscall_map 초기화
    //    - TracepointManager 내부에 objs.SyscallMap이 있다고 가정
    //    - (아래는 mgr.Objs() Getter나 직접 mgr.objs.SyscallMap 접근 등 프로젝트 구조에 맞게 수정)
    if mgr.Objs().SyscallMap != nil {
        if err := syscalls.PopulateSyscallMap(mgr.Objs().SyscallMap); err != nil {
            log.Fatalf("Failed to populate syscall map: %v", err)
        }
        log.Println("Populated syscall_map with known syscalls.")
    } else {
        log.Println("Warning: SyscallMap is nil, skipping population.")
    }

    // Poddetail Lister 생성 및 글로벌 설정
    log.Printf("Creating PodDetailLister for node: %s", nodeName)
    containerLister, err := container.NewPodDetailLister(dynClient, nodeName)
    if err != nil {
        log.Fatalf("Failed to create PodDetailLister: %v", err)
    }
    container.SetGlobalLister(containerLister)

    // Policy Lister 생성 및 글로벌 설정
    policyLister := policy.NewPolicyLister(dynClient)
    policy.SetGlobalPolicyLister(policyLister)

    // Lister들 시작(poddetail)
    log.Println("Starting PodDetailLister...")
    if err := containerLister.Start(context.Background()); err != nil {
        log.Fatalf("Failed to start PodDetailLister: %v", err)
    }
    defer containerLister.Stop()

    // 초기 pod 정보 출력
    log.Println("=== Initial Pod Details ===")
    pods, err := containerLister.GetPodDetails()
    if err != nil {
        log.Printf("Failed to get initial pod details: %v", err)
    } else {
        if len(pods) == 0 {
            log.Printf("No pods found on node %s", nodeName)
        } else {
            log.Printf("Successfully retrieved pod details. Found %d pods on node %s", len(pods), nodeName)
            for _, pod := range pods {
                log.Printf("Pod: %s (Namespace: %s)", pod.Spec.PodName, pod.Spec.Namespace)
                if len(pod.Spec.Containers) == 0 {
                    log.Printf("  No containers found in pod")
                }
                for _, container := range pod.Spec.Containers {
                    log.Printf("  Container: %s", container.ContainerName)
                    log.Printf("    - Container ID: %s", container.ContainerID)
                    log.Printf("    - PID Namespace: %s", container.PIDNamespace)
                    log.Printf("    - Mount Namespace: %s", container.MountNamespace)
                    log.Printf("    - Cgroup ID: %s", container.CgroupID)
                }
            }
        }
    }
    log.Println("=== End of Pod Details ===")

    // policy lister 시작
    if err := policyLister.Start(context.Background()); err != nil {
        panic(err)
    }
    defer policyLister.Stop()

    // Policy Matching 초기화
    policy.InitPolicyMatching(nodeName)

    // Kafka 프로듀서 초기화 (예: localhost:9092)
    err = aggregator.InitKafkaProducer("113.198.229.153:3001")
    if err != nil {
        log.Fatalf("Failed to init Kafka producer: %v", err)
    }
    defer aggregator.CloseKafkaProducer()

    // aggregator 시작
    eventsChan := mgr.EventsChan() // <-chan []byte
    aggregator.StartAggregator(eventsChan, 2) 
    // "2" → worker 고루틴 개수 예시 (또는 원하는 숫자)

    // 시그널 채널 생성
    sigChan := make(chan os.Signal, 1)
    signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

    // 여기서 시그널을 기다리며 대기
    log.Println("Waiting for Ctrl+C or SIGTERM...")

    <-sigChan // 시그널 수신 → 빠져나옴

    log.Println("Shutting down gracefully...")
}
