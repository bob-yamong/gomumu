SHELL := /bin/bash

# bpf2go 관련 설정
BPF2GO_PKG      := github.com/cilium/ebpf/cmd/bpf2go
BPF_PACKAGE_NAME := rawtp
BPF_CFLAGS       := "-O2 -g -Wall -Werror -I/usr/include -I/usr/include/x86_64-linux-gnu -I/home/nukunga/Desktop/gomumu/bpf/vmlinux -D__TARGET_ARCH_x86"
BPF_SOURCE       := bpf/raw_tracepoint.bpf.c
BPF_OUT_DIR      := pkg/bpfGo/rawtp
BPF_OUT_STEM     := rawtp_bpf

# Go 빌드 설정
GO      := go
CMD_DIR := ./cmd/yamong
TARGET  := bin/yamong

# 모듈 이름 (go mod init 시 사용)
MODULE_NAME := github.com/bob-yamong/gomumu

.PHONY: all bpf build clean init go-mod-init tidy

## all: 전체 빌드 (bpf + go build)
all: build

## bpf: bpf2go로 eBPF 오브젝트 + Go 래퍼 파일 생성
bpf:
	@echo "===> Generating eBPF code with bpf2go..."
	GOPACKAGE=$(BPF_PACKAGE_NAME) \
	$(GO) run $(BPF2GO_PKG) \
		-cc clang \
		-cflags $(BPF_CFLAGS) \
		-output-dir $(BPF_OUT_DIR) \
		-output-stem $(BPF_OUT_STEM) \
		rawtp \
		$(BPF_SOURCE)

## build: bpf 후 Go 바이너리 빌드
build: bpf
	@echo "===> Building Go binary..."
	$(GO) build -o $(TARGET) $(CMD_DIR)

## clean: 생성물 정리 + go clean
clean:
	@echo "===> Cleaning up..."
	rm -f $(TARGET)
	rm -f $(BPF_OUT_DIR)/$(BPF_OUT_STEM)*.go
	rm -f $(BPF_OUT_DIR)/$(BPF_OUT_STEM)*.o
	$(GO) clean -cache -modcache -i -r

## init: go mod init + go mod tidy
init: go-mod-init tidy

## go-mod-init: go.mod 파일 초기화
go-mod-init:
	@if [ ! -f go.mod ]; then \
		echo "===> Initializing go.mod with 'go mod init $(MODULE_NAME)'"; \
		$(GO) mod init $(MODULE_NAME); \
	else \
		echo "go.mod already exists. Skipping 'go mod init'."; \
	fi

## tidy: go mod tidy
tidy:
	@echo "===> Running go mod tidy..."
	$(GO) mod tidy
