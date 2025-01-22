BUILD_DIR := ../pkg/eBPF/build

# 빌드할 소스 파일 목록
BPF_SRC := raw_tracepoint.bpf.c tracepoint.bpf.c enforcement.bpf.c

# .bpf.c 파일을 .bpf.o 파일로 변환
BPF_OBJ := $(BPF_SRC:%.bpf.c=$(BUILD_DIR)/%.bpf.o)

# 컴파일러 및 플래그 설정
CLANG := clang
CFLAGS := -O2 -g -target bpf -Wall -Werror \
          -I./vmlinux/x86 -I/usr/include -I/usr/include/x86_64-linux-gnu

# 빌드 타겟
all: $(BPF_OBJ)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# 개별 파일 빌드 규칙
$(BUILD_DIR)/%.bpf.o: %.bpf.c
	mkdir -p $(BUILD_DIR)
	$(CLANG) $(CFLAGS) -c $< -o $@

# 정리(clean) 타겟
clean:
	rm -rf $(BUILD_DIR)/*.bpf.o
