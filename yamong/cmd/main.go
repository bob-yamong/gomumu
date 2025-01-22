package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/bob-yamong/gomumu/yamong/pkg/eBPF"
	"github.com/bob-yamong/gomumu/yamong/pkg/ringbuf"
)

func main() {
    // 1) BPF 프로그램 로드 & attach
    mgr, err := eBPF.NewTracepointManager("../pkg/eBPF/build/tracepoint.bpf.o")
    if err != nil {
        log.Fatalf("Failed to create TracepointManager: %v", err)
    }
    defer mgr.Close()

    // 2) aggregator 시작
    eventsChan := mgr.EventsChan() // <-chan []byte
    ringbuf.StartAggregator(eventsChan, 2) 
    // "2" → worker 고루틴 개수 예시 (또는 원하는 숫자)

    // 시그널 채널 생성
    sigChan := make(chan os.Signal, 1)
    signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

    // 여기서 시그널을 기다리며 대기
    log.Println("Waiting for Ctrl+C or SIGTERM...")

    <-sigChan // 시그널 수신 → 빠져나옴

    log.Println("Shutting down gracefully...")
}
