package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"
    "context"

    "k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	// Change if your actual module path differs:
	"github.com/bob-yamong/gomumu/yamong/pkg/eBPF"
	//"github.com/bob-yamong/gomumu/yamong/pkg/ringbuf/aggregator"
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
    

    /*// BPF 프로그램 로드 & attach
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
   */
	// 4. Start aggregator for tracepoint events
	tracepointChan  := tMgr.EventsChan() // <-chan ringbuf.Record (or []byte in older code)
	aggregator.StartAggregator(tracepointChan, 2) // "2" as an example worker count

	// 5. Start your LSM enforcement eBPF loader
	lsmMgr, err := eBPF.NewLSMEnforcementManager("../pkg/eBPF/build/enforcement.bpf.o")
	if err != nil {
		log.Fatalf("Failed to start LSM enforcement: %v", err)
	}
	defer lsmMgr.Close()

	// 6. LSM aggregator
	lsmChan := lsmMgr.EventsChan() // chan []byte
    aggregator.StartLSMAggregator(lsmChan, 2)

	// 7. Wait for Ctrl+C or SIGTERM
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	log.Println("Waiting for Ctrl+C or SIGTERM...")
	<-sigChan

	// 7. Graceful shutdown
	log.Println("Shutting down gracefully...")
	// Defer statements will close aggregator, tracepoint manager, LSM, etc.
}
