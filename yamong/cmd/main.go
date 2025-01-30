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
    
    // Poddetail Lister 생성 및 글로벌 설정
	containerLister := container.NewPodDetailLister(dynClient, nodeName)
	container.SetGlobalLister(containerLister)

    // Policy Lister 생성 및 글로벌 설정
    policyLister := policy.NewPolicyLister(dynClient)
    policy.SetGlobalPolicyLister(policyLister)

    // Lister들 시작(poddetail)
	if err := containerLister.Start(context.Background()); err != nil {
		panic(err)
	}
	defer containerLister.Stop()

    // 현재 노드의 컨테이너 목록 출력
    log.Printf("Checking containers for node: %s\n", nodeName)
    log.Println("Current containers in this node:")
    podDetails, err := containerLister.GetPodDetails()
    if err != nil {
        log.Printf("Failed to get pod details: %v\n", err)
    } else {
        log.Printf("Found %d pod details\n", len(podDetails))  // 찾은 pod 개수 출력
        if len(podDetails) == 0 {
            log.Println("No pod details found for this node")
        }
        for _, pod := range podDetails {
            log.Printf("Pod: %s\n", pod.Spec.PodName)
            log.Printf("Namespace: %s\n", pod.Spec.Namespace)
            log.Printf("NodeName: %s\n", pod.Spec.NodeName)  // 노드 이름도 출력
            log.Printf("Containers:\n")
            for _, container := range pod.Spec.Containers {
                log.Printf("  - Container Name: %s\n", container.ContainerName)
                log.Printf("    Container ID: %s\n", container.ContainerID)
            }
            log.Println("-------------------")
        }
    }

    // plicy lister 시작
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

    // BPF 프로그램 로드 & attach
    mgr, err := eBPF.NewTracepointManager("../pkg/eBPF/build/tracepoint.bpf.o")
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
