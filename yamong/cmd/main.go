package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/bob-yamong/gomumu/yamong/pkg/container"
	"github.com/bob-yamong/gomumu/yamong/pkg/eBPF"
	"github.com/bob-yamong/gomumu/yamong/pkg/policy"
	"github.com/bob-yamong/gomumu/yamong/pkg/ringbuf/aggregator"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

// Change if your actual module path differs:

// var (
// 	nodeName     = flag.String("nodeName", os.Getenv("NODE_NAME"), "Kubernetes node name")
// 	kafkaBrokers = flag.String("kafkaBrokers", os.Getenv("KAFKA_BROKERS"), "Kafka brokers address")
// )

// func main() {
// 	// flag.Parse()

// 	// 노드 이름 검증
// 	// 데몬셋 manifest에 정의해주면 알아서 파싱해옴
// 	if *nodeName == "" {
// 		// NODE_NAME 환경변수가 없고, 커맨드라인 인자로도 지정되지 않은 경우
// 		log.Fatal("Node name must be specified via NODE_NAME env or -nodeName flag")
// 	}
// 	log.Printf("Current NODE_NAME: %s\n", *nodeName) // 노드 이름 출력

// 	// Kafka 브로커 주소 검증
// 	if *kafkaBrokers == "" {
// 		log.Fatal("Kafka brokers must be specified via KAFKA_BROKERS env or -kafkaBrokers flag")
// 	}

// 	config, err := rest.InClusterConfig()
// 	if err != nil {
// 		panic(err)
// 	}
// 	dynClient, err := dynamic.NewForConfig(config)
// 	if err != nil {
// 		panic(err)
// 	}

// 	// Poddetail Lister 생성 및 글로벌 설정
// 	log.Printf("Creating PodDetailLister for node: %s", *nodeName)
// 	containerLister, err := container.NewPodDetailLister(dynClient, *nodeName)
// 	if err != nil {
// 		log.Fatalf("Failed to create PodDetailLister: %v", err)
// 	}
// 	container.SetGlobalLister(containerLister)

// 	// Policy Lister 생성 및 글로벌 설정
// 	policyLister := policy.NewPolicyLister(dynClient)
// 	policy.SetGlobalPolicyLister(policyLister)

// 	// Lister들 시작(poddetail)
// 	log.Println("Starting PodDetailLister...")
// 	if err := containerLister.Start(context.Background()); err != nil {
// 		log.Fatalf("Failed to start PodDetailLister: %v", err)
// 	}
// 	defer containerLister.Stop()

// 	// policy lister 시작
// 	if err := policyLister.Start(context.Background()); err != nil {
// 		panic(err)
// 	}
// 	defer policyLister.Stop()

// 	// 1. Initialize Kafka producer
// 	err = aggregator.InitKafkaProducer(*kafkaBrokers)
// 	if err != nil {
// 		log.Fatalf("Failed to init Kafka producer: %v", err)
// 	}
// 	defer aggregator.CloseKafkaProducer()

// 	// 2. Create and start the tracepoint manager
// 	tMgr, err := eBPF.NewTracepointManager("")
// 	if err != nil {
// 		log.Fatalf("Failed to create TracepointManager: %v", err)
// 	}
// 	defer tMgr.Close()

// 	policy.SetMonitoredDevicesMap(tMgr.Objs().MonitoredDevices)

// 	// 4. Start aggregator for tracepoint events
// 	tracepointChan := tMgr.EventsChan()             // <-chan ringbuf.Record (or []byte in older code)
// 	aggregator.StartTPAggregator(tracepointChan, 2) // "2" as an example worker count

// 	// // 5. Start your LSM enforcement eBPF loader
// 	// // TODO embedding bpf object file
// 	lsmMgr, err := eBPF.NewLSMEnforcementManager("")
// 	if err != nil {
// 		log.Fatalf("Failed to start LSM enforcement: %v", err)
// 	}
// 	defer lsmMgr.Close()

// 	// 6. LSM aggregator
// 	lsmChan := lsmMgr.EventsChan() // chan []byte
// 	aggregator.StartLSMAggregator(lsmChan, 2)

// 	// 7.Policy Matching 초기화 전에 PolicyFeeder 생성
// 	policy.NewPolicyFeeder(lsmMgr.Objs().PolicyMap, tMgr.Objs().SyscallMap, tMgr.Objs().NetworkMap)

// 	// 8.Policy Matching 초기화 (feeder 전달)
// 	policy.InitPolicyMatching(*nodeName)

// 	// 9. Wait for Ctrl+C or SIGTERM
// 	sigChan := make(chan os.Signal, 1)
// 	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

// 	log.Println("Waiting for Ctrl+C or SIGTERM...")
// 	<-sigChan

// 	// 10. Graceful shutdown
// 	log.Println("Shutting down gracefully...")
// 	// Defer statements will close aggregator, tracepoint manager, LSM, etc.
// }

var (
	// nodeName     = flag.String("nodeName", os.Getenv("NODE_NAME"), "Kubernetes node name")
	// kafkaBrokers = flag.String("kafkaBrokers", os.Getenv("KAFKA_BROKERS"), "Kafka brokers address")
	nodeName     = "bob26-ubuntu-4"
	kafkaBrokers = "113.198.229.153:3002"
)

func main() {
	// flag.Parse()

	// 노드 이름 검증
	// 데몬셋 manifest에 정의해주면 알아서 파싱해옴
	if nodeName == "" {
		// NODE_NAME 환경변수가 없고, 커맨드라인 인자로도 지정되지 않은 경우
		log.Fatal("Node name must be specified via NODE_NAME env or -nodeName flag")
	}
	log.Printf("Current NODE_NAME: %s\n", nodeName) // 노드 이름 출력

	// Kafka 브로커 주소 검증
	if kafkaBrokers == "" {
		log.Fatal("Kafka brokers must be specified via KAFKA_BROKERS env or -kafkaBrokers flag")
	}

	config, err := rest.InClusterConfig()
	if err != nil {
		panic(err)
	}
	dynClient, err := dynamic.NewForConfig(config)
	if err != nil {
		panic(err)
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

	// policy lister 시작
	if err := policyLister.Start(context.Background()); err != nil {
		panic(err)
	}
	defer policyLister.Stop()

	// 1. Initialize Kafka producer
	err = aggregator.InitKafkaProducer(kafkaBrokers)
	if err != nil {
		log.Fatalf("Failed to init Kafka producer: %v", err)
	}
	defer aggregator.CloseKafkaProducer()

	// 2. Create and start the tracepoint manager
	tMgr, err := eBPF.NewTracepointManager("")
	if err != nil {
		log.Fatalf("Failed to create TracepointManager: %v", err)
	}
	defer tMgr.Close()

	policy.SetMonitoredDevicesMap(tMgr.Objs().MonitoredDevices)

	// 4. Start aggregator for tracepoint events
	tracepointChan := tMgr.EventsChan()             // <-chan ringbuf.Record (or []byte in older code)
	aggregator.StartTPAggregator(tracepointChan, 2) // "2" as an example worker count

	// // 5. Start your LSM enforcement eBPF loader
	// // TODO embedding bpf object file
	lsmMgr, err := eBPF.NewLSMEnforcementManager("")
	if err != nil {
		log.Fatalf("Failed to start LSM enforcement: %v", err)
	}
	defer lsmMgr.Close()

	// 6. LSM aggregator
	lsmChan := lsmMgr.EventsChan() // chan []byte
	aggregator.StartLSMAggregator(lsmChan, 2)

	// 7.Policy Matching 초기화 전에 PolicyFeeder 생성
	policy.NewPolicyFeeder(lsmMgr.Objs().PolicyMap, tMgr.Objs().SyscallMap, tMgr.Objs().NetworkMap)

	// 8.Policy Matching 초기화 (feeder 전달)
	policy.InitPolicyMatching(nodeName)

	// 9. Wait for Ctrl+C or SIGTERM
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	log.Println("Waiting for Ctrl+C or SIGTERM...")
	<-sigChan

	// 10. Graceful shutdown
	log.Println("Shutting down gracefully...")
	// Defer statements will close aggregator, tracepoint manager, LSM, etc.
}
