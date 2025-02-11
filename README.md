# Poject Gomumu

## Prequisite

```sh
bash ./scripts/lsm-config.sh
sudo reboot
bash ./scripts/install-dependencies.sh
```

## How to Run

```sh
sudo go run ./yamong/cmd/main.go
```

## Directory Structure

```sh
gomumu
├── go.mod
├── go.sum
├── README.md
├── scripts
│   ├── container-info.sh
│   ├── install-dependencies.sh
│   ├── lsm-config.sh
│   └── vmlinux.sh
└── yamong
    ├── bpf
    │   ├── enforcement.bpf.c
    │   ├── lsm_bpf.h
    │   ├── lsm_policy.h
    │   ├── Makefile
    │   ├── tp_struct.h
    │   ├── tp_helpers.h
    │   ├── tracepoint.bpf.c
    │   └── vmlinux
    │       ├── arm
    │       │   ├── vmlinux_62.h
    │       │   └── vmlinux.h -> vmlinux_62.h
    │       ├── arm64
    │       │   ├── vmlinux_516.h
    │       │   ├── vmlinux_601.h
    │       │   └── vmlinux.h -> vmlinux_601.h
    │       ├── riscv
    │       │   ├── vmlinux_602.h
    │       │   └── vmlinux.h -> vmlinux_602.h
    │       ├── vmlinux.h -> x86/vmlinux.h
    │       └── x86
    │           ├── vmlinux_680.h
    │           └── vmlinux.h -> ./vmlinux_680.h
    ├── cmd
    │   ├── main.go
    │   └── yamong
    ├── pkg
    │   ├── container
    │   │   └── docker.go
    │   ├── eBPF
    │   │   ├── build
    │   │   │   ├── enforcement.bpf.o
    │   │   │   └── tracepoint.bpf.o
    │   │   ├── enforcement.go
    │   │   ├── generate.go
    │   │   └── tracepoint.go
    │   ├── handler
    │   │   └── handler.go
    │   ├── kafka
    │   │   └── kafka.go
    │   ├── policy
    │   │   ├── inotifier.go
    │   │   ├── loader.go
    │   │   ├── container.go
    │   │   ├── tp_policy.go
    │   │   └── lsm_policy.go
    │   ├── ringbuf
    │   │   ├── aggregator
    │   │   │   └── aggregator.go
    │   │   └── model
    │   │       ├── lsm_model.go
    │   │       └── tracepoint_model.go
    │   └── syscalls
    │       └── syscalls.go
    └── policy
        └── policy.yaml
```

- `/bpf`: 커널 이벤트를 읽어서 링버퍼에 쓰는 역할(tracepoint, lsm만 존재(기존 raw_tracepoint는 tracepoint/raw_syscalls로 대체 됨))
- `/pkg/eBPF`
  - ~~`generate.go`: bpf.c파일을 bpf2go를 이용해서 .o파일로 변환~~
  - ~~``raw_tracepoint.go`: generate.go에서 생성된 .o파일을 cilium/ebpf를 이용해서 load + attach + 링버퍼에서 이벤트를 읽어오는 역할 + 맵 업데이트~~
  - `tracepoint.go`: Makefile을 통해 빌드된 .o 파일을 cilium/ebpf를 이용해서 load + attach + ringbuf 읽기(goroutine 사용)
- `/pkg/syscalls`
  - `syscalls.go`: 시스템콜 번호와 이름을 매핑하여 main.go 시작 시점에 호출해서 map에 저장
- `/pkg/policy`
  - `loader.go`: policy.yaml파일을 읽고, 정책을 파싱 하여 raw_tracepoint.go의 맵 업데이트 함수를 호출하여 맵 업데이트
  - `inotifier.go`: policy.yaml 파일의 변경을 감지하고, loader.go의 정책 로드 함수를 호출하는 역할
- `/pkg/ringbuf`
  - ~~``ringbuf.go`: raw_tracepoint.go에서 읽은 링버퍼 데이터를 처리하는 역할 -> 링버퍼에서 읽은 이벤트 데이터를 파싱해서 필터링하거나 변환~~
  - `/model/model.go`: ringbuf에서 보내는 구조체를 go에서 파싱할 수 있도록 EventT 구조체를 선언하고 데이터를 EventT 구조체로 변환
  - `/aggregator/aggregator.go`: 파싱된 ringbuf 데이터를 여러(main.go에서 정의한 수만큼) goroutine(worker)에서 처리, batch처리(1만개 or 3초)마다 flush하여 kafka로 전송(kafka 전송 함수에 토픽 작성해야함)
- `/pkg/kafka`
  - `kafka.go`: ringbuf에서 처리된 데이터를 kafka로 전송하는 역할

## How to Build bpf.c

1. `yamong/pkg/eBPF`안에 `build` 디렉토리 생성
2. `yamong/bpf`에서 make를 통해 bpf.c 코드 빌드

```sh
eBPF
├── build
│   ├── enforcement.bpf.o
│   └── tracepoint.bpf.o
├── enforcement.go
├── generate.go
└── tracepoint.go
```

## BPF Debug Guide

1. Check if the bpf program is loaded

   ```sh
   sudo bpftool prog show
   ```

2. Check if the bpf program is attached

   ```sh
    sudo bpftool prog list
   ```

3. Check if the bpf program is running

   ```sh
   sudo bpftool prog tracelog -p <prog_id>
   ```

4. Check map entries
   ```sh
    sudo bpftool map show
   ```
   ```sh
   sudo bpftool map dump id <map_id>
   ```
   ```sh
   sudo bpftool map dump id <map_id> key <key>
   ```
