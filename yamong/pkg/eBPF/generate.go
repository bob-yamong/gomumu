//go:build generate
// +build generate

package eBPF

/*
 이 파일은 "go generate"를 통해 eBPF 소스(.bpf.c)를 컴파일하여
 .o 파일과 그에 대응하는 Go 소스(임베딩 코드)를 자동 생성하기 위한 것입니다.

 사용 방법:
   1) cd 프로젝트 루트 디렉터리 (또는 pkg/eBPF 디렉터리)
   2) go generate ./...   (또는 go generate)

 그러면 아래 주석의 bpf2go 명령들이 실행되어,
 enforcement, tracepoint, raw_tracepoint 관련 .o 및 .go 파일이 생성됩니다.
*/
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -I../../bpf/vmlinux -I/usr/include -I/usr/include/x86_64-linux-gnu" -output-dir build -output-stem enforcement_bpf -go-package eBPF Enforcement ../../bpf/enforcement.bpf.c

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -I../../bpf/vmlinux -I/usr/include -I/usr/include/x86_64-linux-gnu" -output-dir build -output-stem tracepoint_bpf -go-package eBPF Tracepoint ../../bpf/tracepoint.bpf.c

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -I../../bpf/vmlinux -I/usr/include -I/usr/include/x86_64-linux-gnu" -output-dir build -output-stem raw_tracepoint_bpf -go-package eBPF RawTracepoint ../../bpf/raw_tracepoint.bpf.c
