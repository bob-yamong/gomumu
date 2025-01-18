# Poject Gomumu

## Directory Struct
```sh
gomumu
├── README.md
├── bpf
│   ├── bpf_map_structs.h
│   ├── enforcement.bpf.c
│   ├── map.h
│   ├── policy_map_structs.h
│   ├── raw_tracepoint.bpf.c
│   ├── struct.h
│   ├── tracepoint.bpf.c
│   └── vmlinux
│       ├── arm
│       │   ├── vmlinux.h -> vmlinux_62.h
│       │   └── vmlinux_62.h
│       ├── arm64
│       │   ├── vmlinux.h -> vmlinux_601.h
│       │   ├── vmlinux_516.h
│       │   └── vmlinux_601.h
│       ├── riscv
│       │   ├── vmlinux.h -> vmlinux_602.h
│       │   └── vmlinux_602.h
│       ├── vmlinux.h -> x86/vmlinux.h
│       └── x86
│           ├── vmlinux.h -> ./vmlinux_680.h
│           └── vmlinux_680.h
├── cmd
│   ├── yamong
│   │   └── main.go
│   ├── yamong-contoller
│   │   └── main.go
│   └── yamong-operator
│       └── main.go
├── go.mod
├── go.sum
├── pkg
│   ├── container
│   │   └── docker.go
│   ├── eBPF
│   │   ├── enforcement.go
│   │   ├── generate.go
│   │   ├── raw_tracepoint.go
│   │   └── tracepoint.go
│   ├── handler
│   │   └── handler.go
│   ├── kafka
│   │   └── kafka.go
│   ├── policy
│   │   ├── inotifier.go
│   │   └── loader.go
│   └── ringbuf
│       └── ringbuf.go
└── policy
    └── policy.yaml
```

- `/bpf`:  커널 이벤트를 읽어서 링버퍼에 쓰는 역할
- `/pkg/eBPF`
    - `generate.go`: bpf.c파일을 bpf2go를 이용해서 .o파일로 변환   - `raw_tracepoint.go`: generate.go에서 생성된 .o파일을 cilium/ebpf를 이용해서 load + attach + 링버퍼에서 이벤트를 읽어오는 역할 + 맵 업데이트
- `/pkg/policy`
    - `loader.go`: policy.yaml파일을 읽고, 정책을 파싱 하여 raw_tracepoint.go의 맵 업데이트 함수를 호출하여 맵 업데이트
    - `inotifier.go`: policy.yaml 파일의 변경을 감지하고, loader.go의 정책 로드 함수를 호출하는 역할
- `/pkg/ringbuf`
    - `ringbuf.go`: raw_tracepoint.go에서 읽은 링버퍼 데이터를 처리하는 역할 -> 링버퍼에서 읽은 이벤트 데이터를 파싱해서 필터링하거나 변환
- `/pkg/kafka`
    `kafka.go`: 링버퍼에서 처리된 데이터를 kafka로 전송하는 역할


## How to Build bpf.c
1. `go generate ./...` 를 통해 bpf.c 코드 빌드
1.  안돌아가는 코드 그냥 다 주석처리 되어있음(타입 안에 포인터 사용 -> 내부 필드가 포인터면 안됨, 구조체 바꾸면 될지도?) 