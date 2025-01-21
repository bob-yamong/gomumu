package main

import (
	"log"
	"yamong/pkg/eBPF"
	"yamong/pkg/handler"
	"yamong/pkg/policy"
)

func main() {
    // BPF 프로그램 로드 및 초기화
    err := eBPF.InitializeBPF()
    if err != nil {
        log.Fatalf("Failed to initialize eBPF: %v", err)
    }

    // 정책 로드
    policy, err := policy.LoadPolicy("policy.yaml")
    if err != nil {
        log.Fatalf("Failed to load policy: %v", err)
    }

    // 로그 수집 및 분석
    handler.HandleLogs(policy)
}
