# 기본 변수 설정
PROJ_ROOT := $(shell pwd)
BPF_DIR := $(PROJ_ROOT)/yamong/bpf
BPF_BUILD_DIR := $(PROJ_ROOT)/yamong/pkg/eBPF/build
GO_BUILD_DIR := $(PROJ_ROOT)/bin
CLANG ?= clang
CFLAGS := -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 \
          -I$(BPF_DIR)/vmlinux \
          -I$(BPF_DIR) \
          -I/usr/include \
          -I/usr/include/x86_64-linux-gnu \
          -I/usr/local/include

# Go 관련 변수
GO ?= go
GOOS ?= linux
GOARCH ?= amd64
GO_BUILD_FLAGS := -v

# 이미지 관련 변수
IMG ?= yamong:latest  # build.sh에서 전달받을 이미지 태그

.PHONY: all clean build docker-build deploy

all: build

# BPF 프로그램 빌드
$(BPF_BUILD_DIR)/%.bpf.o: $(BPF_DIR)/%.bpf.c
	@mkdir -p $(BPF_BUILD_DIR)
	$(CLANG) $(CFLAGS) -c $< -o $@

# Go 프로그램 빌드
$(GO_BUILD_DIR)/yamong: $(BPF_BUILD_DIR)/tracepoint.bpf.o $(BPF_BUILD_DIR)/enforcement.bpf.o
	@mkdir -p $(GO_BUILD_DIR)
	CGO_ENABLED=1 GOOS=$(GOOS) GOARCH=$(GOARCH) \
		$(GO) build $(GO_BUILD_FLAGS) \
		-o $@ ./yamong/cmd/main.go

# 전체 빌드
build: $(BPF_BUILD_DIR)/tracepoint.bpf.o $(BPF_BUILD_DIR)/enforcement.bpf.o $(GO_BUILD_DIR)/yamong

# Docker 이미지 빌드
docker-build: build
	docker build -t $(IMG) \
		--build-arg BPF_TARGET_ARCH=x86 \
		-f Dockerfile .

# Kubernetes 배포
deploy: ## Deploy to Kubernetes cluster
	@echo "Deploying to Kubernetes with image: $(IMG)"
	kubectl apply -f ./yaml_script/yamong.yaml

# 클린
clean:
	rm -rf $(BPF_BUILD_DIR)
	rm -rf $(GO_BUILD_DIR)

# 의존성 설치
deps:
	$(GO) mod download
	$(GO) mod tidy
	bash ./scripts/install_dependencies.sh

# 테스트
test:
	$(GO) test -v ./...

# 도움말
help:
	@echo "Available targets:"
	@echo "  build        - Build BPF and Go programs"
	@echo "  docker-build - Build Docker image"
	@echo "  deploy       - Deploy to Kubernetes cluster"
	@echo "  clean        - Clean build artifacts"
	@echo "  deps         - Install dependencies"
	@echo "  test         - Run tests"
