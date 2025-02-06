package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"

	// Change if your actual module path differs:
	"github.com/bob-yamong/gomumu/yamong/pkg/eBPF"
	"github.com/bob-yamong/gomumu/yamong/pkg/ringbuf/aggregator"
	"github.com/bob-yamong/gomumu/yamong/pkg/syscalls"
)

func main() {
	// 1. Initialize Kafka producer
	err := aggregator.InitKafkaProducer("113.198.229.153:3001")
	if err != nil {
		log.Fatalf("Failed to init Kafka producer: %v", err)
	}
	defer aggregator.CloseKafkaProducer()

	// 2. Create and start the tracepoint manager
	tMgr, err := eBPF.NewTracepointManager("../pkg/eBPF/build/tracepoint.bpf.o")
	if err != nil {
		log.Fatalf("Failed to create TracepointManager: %v", err)
	}
	defer tMgr.Close()

	// 3. Populate the syscall map (if present)
	if tMgr.Objs().SyscallMap != nil {
		if err := syscalls.PopulateSyscallMap(tMgr.Objs().SyscallMap); err != nil {
			log.Fatalf("Failed to populate syscall map: %v", err)
		}
		log.Println("Populated syscall_map with known syscalls.")
	} else {
		log.Println("Warning: SyscallMap is nil, skipping population.")
	}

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
