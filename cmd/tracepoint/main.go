package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"project/cmd/tracepoint/kafka"
	"project/cmd/tracepoint/policy"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" bpf ./bpf/tracepoint.bpf.c -- -I./bpf

func main() {
	// Allow the current process to lock memory for eBPF resources
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal(err)
	}

	// Load pre-compiled programs and maps into the kernel
	objs := bpfObjects{}
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("loading objects: %v", err)
	}
	defer objs.Close()

	tp_enter, err := link.Tracepoint("raw_syscalls", "sys_enter", objs.HandleSysEnter, nil)
	if err != nil {
		log.Fatalf("opening tracepoint: %s", err)
	}
	defer tp_enter.Close()

	tp_exit, err := link.Tracepoint("raw_syscalls", "sys_exit", objs.HandleSysExit, nil)
	if err != nil {
		log.Fatalf("opening tracepoint: %s", err)
	}
	defer tp_exit.Close()

	// 정책 관리자 초기화
	policyManager := policy.NewPolicyManager(objs.SyscallArray)

	// 정책 로더 초기화
	policyLoader := policy.NewPolicyLoader("policy/policy.yaml")

	// 정책 로드 및 감시 시작
	go func() {
		if err := policyLoader.WatchPolicy(policyManager); err != nil {
			log.Fatalf("Failed to watch policy: %v", err)
		}
	}()

	// Kafka 프로듀서 초기화
	producer, err := kafka.NewProducer(
		[]string{"113.198.229.153:3001", "113.198.229.153:3002", "113.198.229.153:3003"},
		"syscall_events",
	)
	if err != nil {
		log.Fatalf("Failed to create Kafka producer: %v", err)
	}

	// 이벤트 처리 함수
	eventHandler := func(event *Event) {
		if err := producer.SendEvent(event); err != nil {
			log.Printf("Failed to send event: %v", err)
		}
	}

	// Ring buffer 설정
	rb, err := ringbuf.NewReader(objs.Rb)
	if err != nil {
		log.Fatalf("Failed to create ring buffer reader: %v", err)
	}
	defer rb.Close()

	// 이벤트 처리 루프
	go func() {
		for {
			fmt.Printf("test")
			record, err := rb.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				log.Printf("Error reading from ring buffer: %v", err)
				continue
			}

			// RawSample 데이터를 16진수로 찍어보기
			log.Printf("Raw ring buffer data (hex): %x", record.RawSample)

			var event Event
			if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &event); err != nil {
				log.Printf("Failed to parse event: %v", err)
				continue
			}

			// 파싱된 이벤트 구조체 출력
			log.Printf("Parsed event: %+v", event)

			// 이벤트 핸들러 실행
			eventHandler(&event)
		}
	}()

	// 시그널 처리
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	<-sigChan
}
