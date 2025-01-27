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

# Docker 관련 변수
# DOCKER ?= docker
# IMAGE_NAME := yamong
# IMAGE_TAG ?= latest

# 이미지 관련 변수
IMAGE_NAME ?= yamong
IMAGE_TAG ?= latest
IMAGE = $(IMAGE_NAME):$(IMAGE_TAG)

.PHONY: all clean build # docker-build docker-push image

all: build

# BPF 프로그램 빌드
$(BPF_BUILD_DIR)/%.bpf.o: $(BPF_DIR)/%.bpf.c
	@mkdir -p $(BPF_BUILD_DIR)
	$(CLANG) $(CFLAGS) -c $< -o $@

# Go 프로그램 빌드
$(GO_BUILD_DIR)/yamong: $(BPF_BUILD_DIR)/tracepoint.bpf.o
	@mkdir -p $(GO_BUILD_DIR)
	CGO_ENABLED=1 GOOS=$(GOOS) GOARCH=$(GOARCH) \
		$(GO) build $(GO_BUILD_FLAGS) \
		-o $@ ./yamong/cmd/main.go

# 전체 빌드
build: $(BPF_BUILD_DIR)/tracepoint.bpf.o $(GO_BUILD_DIR)/yamong

# Docker 이미지 빌드
# docker-build: build
#	$(DOCKER) build -t $(IMAGE_NAME):$(IMAGE_TAG) .

# Docker 이미지 푸시
# docker-push: docker-build
#	$(DOCKER) push $(IMAGE_NAME):$(IMAGE_TAG)

# 이미지 빌드
image: build ## 도커 이미지 빌드
	docker build -t $(IMAGE) \
		--build-arg BPF_TARGET_ARCH=x86 \
		-f build/Dockerfile .

# 클린
clean:
	rm -rf $(BPF_BUILD_DIR)
	rm -rf $(GO_BUILD_DIR)

# 의존성 설치
deps:
	$(GO) mod download
	$(GO) mod tidy

# 테스트
test:
	$(GO) test -v ./...

# 로컬에서 실행
run: build
	sudo $(GO_BUILD_DIR)/yamong \
		-policy ./policy/policy.yaml \
		-nodeName local \
		-cgroupPath /sys/fs/cgroup \
		-procPath /proc \
		-kafkaBrokers localhost:9092

# 도움말
help:
	@echo "Available targets:"
	@echo "  build        - Build BPF and Go programs"
	@echo "  docker-build - Build Docker image"
	@echo "  docker-push  - Push Docker image"
	@echo "  clean        - Clean build artifacts"
	@echo "  deps         - Install dependencies"
	@echo "  test         - Run tests"
	@echo "  run          - Run locally"
	@echo "  image        - Build Docker image"