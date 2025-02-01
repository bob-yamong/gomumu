# Poject Gomumu

## Directory Struct
```sh
gomumu
├── Dockerfile
├── Makefile
├── README.md
├── build.sh
├── go.mod
├── go.sum
├── operator
│   ├── Dockerfile
│   ├── Makefile
│   ├── PROJECT
│   ├── README.md
│   ├── api
│   │   └── v1alpha1
│   │       ├── groupversion_info.go
│   │       ├── poddetail_types.go
│   │       ├── policy_types.go
│   │       └── zz_generated.deepcopy.go
│   ├── bin
│   │   ├── controller-gen -> /home/yamong/gomumu/operator/bin/controller-gen-v0.16.1
│   │   ├── controller-gen-v0.16.1
│   │   ├── kustomize -> /home/yamong/gomumu/operator/bin/kustomize-v5.4.3
│   │   ├── kustomize-v5.4.3
│   │   └── manager
│   ├── cmd
│   │   └── main.go
│   ├── config
│   │   ├── crd
│   │   │   ├── bases
│   │   │   │   ├── watch.yamong.com_poddetails.yaml
│   │   │   │   └── watch.yamong.com_policies.yaml
│   │   │   ├── kustomization.yaml
│   │   │   └── kustomizeconfig.yaml
│   │   ├── default
│   │   │   ├── kustomization.yaml
│   │   │   ├── manager_metrics_patch.yaml
│   │   │   └── metrics_service.yaml
│   │   ├── manager
│   │   │   ├── kustomization.yaml
│   │   │   └── manager.yaml
│   │   ├── manifests
│   │   │   └── kustomization.yaml
│   │   ├── network-policy
│   │   │   ├── allow-metrics-traffic.yaml
│   │   │   └── kustomization.yaml
│   │   ├── prometheus
│   │   │   ├── kustomization.yaml
│   │   │   └── monitor.yaml
│   │   ├── rbac
│   │   │   ├── kustomization.yaml
│   │   │   ├── leader_election_role.yaml
│   │   │   ├── leader_election_role_binding.yaml
│   │   │   ├── metrics_auth_role.yaml
│   │   │   ├── metrics_auth_role_binding.yaml
│   │   │   ├── metrics_reader_role.yaml
│   │   │   ├── poddetail_editor_role.yaml
│   │   │   ├── poddetail_viewer_role.yaml
│   │   │   ├── policy_editor_role.yaml
│   │   │   ├── policy_viewer_role.yaml
│   │   │   ├── role.yaml
│   │   │   ├── role_binding.yaml
│   │   │   └── service_account.yaml
│   │   ├── samples
│   │   │   ├── kustomization.yaml
│   │   │   ├── watch_v1alpha1_poddetail.yaml
│   │   │   └── watch_v1alpha1_policy.yaml
│   │   └── scorecard
│   │       ├── bases
│   │       │   └── config.yaml
│   │       ├── kustomization.yaml
│   │       └── patches
│   │           ├── basic.config.yaml
│   │           └── olm.config.yaml
│   ├── go.mod
│   ├── go.sum
│   ├── hack
│   │   └── boilerplate.go.txt
│   ├── internal
│   │   └── controller
│   │       ├── poddetail_controller.go
│   │       ├── poddetail_controller_test.go
│   │       ├── policy_controller.go
│   │       ├── policy_controller_test.go
│   │       └── suite_test.go
│   ├── pkg
│   │   └── client
│   └── test
│       ├── e2e
│       │   ├── e2e_suite_test.go
│       │   └── e2e_test.go
│       └── utils
│           └── utils.go
├── yamong
│   ├── bpf
│   │   ├── Makefile
│   │   ├── enforcement.bpf.c
│   │   ├── lsm_map.h
│   │   ├── lsm_policy.h
│   │   ├── map.h
│   │   ├── struct.h
│   │   ├── tracepoint.bpf.c
│   │   └── vmlinux
│   │       ├── arm
│   │       │   ├── vmlinux.h -> vmlinux_62.h
│   │       │   └── vmlinux_62.h
│   │       ├── arm64
│   │       │   ├── vmlinux.h -> vmlinux_601.h
│   │       │   ├── vmlinux_516.h
│   │       │   └── vmlinux_601.h
│   │       ├── riscv
│   │       │   ├── vmlinux.h -> vmlinux_602.h
│   │       │   └── vmlinux_602.h
│   │       ├── vmlinux.h -> x86/vmlinux.h
│   │       └── x86
│   │           ├── vmlinux.h -> ./vmlinux_680.h
│   │           └── vmlinux_680.h
│   ├── cmd
│   │   └── main.go
│   ├── common
│   │   ├── match_types.go
│   │   ├── poddetail_types.go
│   │   └── policy_types.go
│   ├── pkg
│   │   ├── container
│   │   │   ├── container_lister.go
│   │   │   ├── docker.go
│   │   │   └── global.go
│   │   ├── eBPF
│   │   │   ├── enforcement.go
│   │   │   ├── generate.go
│   │   │   └── tracepoint.go
│   │   ├── handler
│   │   │   └── handler.go
│   │   ├── kafka
│   │   │   └── kafka.go
│   │   ├── policy
│   │   │   ├── global.go
│   │   │   ├── policy_feeder.go
│   │   │   ├── policy_lister.go
│   │   │   └── policy_mattcher.go
│   │   ├── ringbuf
│   │   │   ├── aggregator
│   │   │   │   └── aggregator.go
│   │   │   └── model
│   │   │       └── model.go
│   │   └── syscalls
│   │       └── syscalls.go
│   ├── policy
│   │   └── policy.yaml
│   └── rawtp
│       ├── cmd
│       │   └── main.go
│       ├── pkg
│       │   ├── container_manager.go
│       │   ├── eventlogger.go
│       │   ├── flush_map.go
│       │   ├── policy.go
│       │   └── syscall_list.go
│       ├── tracepoint.bpf.c
│       └── tracepoint.bpf.go
└── yamong.yaml
```
- operator: operator-sdk를 이용해 만든 코드로, pod의 이벤트에 따라 poddetail_crd업데이트 및 policy_crd 정의. make manifests -> make install을 통해 crd 배포 및 make deploy IMG = <이미지 이름(현재 anseunghyeon)>를 통해 오퍼레이터 pod 배포(컨트롤 플레인에서 kube api와 crd에 대한 생성및 업데이트 권한을 가짐)
- container: 컨테이너의 상태정보 관리
    - container_lister: poddetail crd를 watch 및 lister하는 코드로, 해당 crd의 상태변화에 맞춰 types의 poddetail type에 해당 pod의 컨테이너 정보들을 저장함.
    - global.go: lister정보를 전역에서 싱글톤으로 사용할 수 있게하고, 헬퍼함수들을 정의함.
- policy: 정책의 상태정보 관리 및 정책 맵핑후 ebpf코드에 정책을 내림.
    - policy_lister: policy crd를 watch 및 lister하는 코드로, 해당 crd의 상태변화에 맞춰 types의 policy_types에 해당 policy의 정보들을 저장함.
    - global.go: lister정보를 전역에서 싱글톤으로 사용할 수 있게하고, 헬퍼함수들을 정의함.
    - policy_mattcher: pod와 policy의 정보를 이용해 매칭을 수행하고 해당 정보를 match_type에 저장함.
    - policy_feeder: match_type의 변경시 콜백되며, pod와 policy의 정보를 가져와 ebpf맵을 업데이트. ebpf맵에대한 코드 작성 필요.
  
- `/bpf`:  커널 이벤트를 읽어서 링버퍼에 쓰는 역할(tracepoint, lsm만 존재(기존 raw_tracepoint는 tracepoint/raw_syscalls로 대체 됨))
- `/pkg/eBPF`
    - ~~`generate.go`: bpf.c파일을 bpf2go를 이용해서 .o파일로 변환~~  
    -  ~~``raw_tracepoint.go`: generate.go에서 생성된 .o파일을 cilium/ebpf를 이용해서 load + attach + 링버퍼에서 이벤트를 읽어오는 역할 + 맵 업데이트~~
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
~~``go generate ./...` 를 통해 bpf.c 코드 빌드~~
1. `yamong/bpf`에서 make를 통해 bpf.c 코드 빌드
1. ~~안돌아가는 코드 그냥 다 주석처리 되어있음(타입 안에 포인터 사용 -> 내부 필드가 포인터면 안됨, 구조체 바꾸면 될지도?)~~
