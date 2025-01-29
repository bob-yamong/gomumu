package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/bob-yamong/gomumu/yamong/pkg/eBPF"
	"github.com/bob-yamong/gomumu/yamong/pkg/ringbuf/aggregator"
	"github.com/bob-yamong/gomumu/yamong/pkg/syscalls"
	"github.com/containerd/containerd"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/bob-yamong/gomumu/yamong/pkg/policy"
)

var (
	policyFile   = flag.String("policy", "/policy/policy.yaml", "Path to policy.yaml")
	nodeName     = flag.String("nodeName", os.Getenv("NODE_NAME"), "Kubernetes node name")
	cgroupPath   = flag.String("cgroupPath", os.Getenv("CGROUP_PATH"), "Cgroup mount path in container")
	procPath     = flag.String("procPath", os.Getenv("PROC_BASE_PATH"), "Proc mount path in container")
	kafkaBrokers = flag.String("kafkaBrokers", os.Getenv("KAFKA_BROKERS"), "Kafka brokers address")
)

func main() {
	flag.Parse()

	// 노드 이름 검증
	// 데몬셋 manifest에 정의해주면 알아서 파싱해옴
	if *nodeName == "" {
		// NODE_NAME 환경변수가 없고, 커맨드라인 인자로도 지정되지 않은 경우
		log.Fatal("Node name must be specified via NODE_NAME env or -nodeName flag")
	}

	// Kafka 브로커 주소 검증
	if *kafkaBrokers == "" {
		log.Fatal("Kafka brokers must be specified via KAFKA_BROKERS env or -kafkaBrokers flag")
	}

	// 1. BPF 프로그램 로드 & attach
	mgr, err := eBPF.NewTracepointManager("")
	if err != nil {
		log.Fatalf("Failed to create TracepointManager: %v", err)
	}
	defer mgr.Close()

	// 2. syscall_map 초기화
	if mgr.Objs().SyscallMap != nil {
		if err := syscalls.PopulateSyscallMap(mgr.Objs().SyscallMap); err != nil {
			log.Fatalf("Failed to populate syscall map: %v", err)
		}
		log.Println("Populated syscall_map with known syscalls.")
	} else {
		log.Println("Warning: SyscallMap is nil, skipping population.")
	}

	// 3. containerd 클라이언트 초기화
	ctrdClient, err := containerd.New("/var/snap/microk8s/common/run/containerd.sock")
	if err != nil {
		log.Fatalf("Failed to create containerd client: %v", err)
	}
	defer ctrdClient.Close()

	// 4. k8s 클라이언트 초기화
	config, err := rest.InClusterConfig()
	if err != nil {
		log.Fatalf("Failed to get k8s config: %v", err)
	}
	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		log.Fatalf("Failed to create k8s client: %v", err)
	}

	// 5. Kafka 프로듀서 초기화
	err = aggregator.InitKafkaProducer(*kafkaBrokers)
	if err != nil {
		log.Fatalf("Failed to init Kafka producer: %v", err)
	}
	defer aggregator.CloseKafkaProducer()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var wg sync.WaitGroup

	// 6. 초기 정책 적용
	if err := policy.UpdatePolicy(
		ctx,
		*policyFile,
		clientset,
		ctrdClient,
		*nodeName,
		*cgroupPath,
		*procPath,
		mgr,
	); err != nil {
		log.Printf("Initial policy update failed: %v", err)
	}

	// 7. 워치 루틴 시작
	wg.Add(1)
	go policy.WatchPolicyFile(
		ctx,
		&wg,
		*policyFile,
		clientset,
		ctrdClient,
		*nodeName,
		*cgroupPath,
		*procPath,
		mgr,
	)

	// 7. 링버퍼 이벤트 처리 시작
	eventsChan := mgr.EventsChan()
	aggregator.StartAggregator(eventsChan, 2)

	// 시그널 핸들링
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	log.Println("All components initialized, waiting for events...")

	<-sigChan
	log.Println("Shutting down gracefully...")

	// 컨텍스트 취소하여 워치 루틴 종료
	cancel()
	wg.Wait()
}
