// cmd/main.go
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"

	// cilium/ebpf 라이브러리
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"

	// fsnotify

	// k8s.io/client-go

	// containerd

	// bpf2go로 생성된 코드 (RawTpBpf)
	"rawtp_go/RawTpBpf"

	// 내부 패키지 (policy, eventlogger, flush_map 등)
	"rawtp_go/pkg"
)

// 아래 주석은 bpf2go 명령 예시
// (프로젝트 구조에 맞춰 조정하세요)
//
//   GOPACKAGE=RawTpBpf go run github.com/cilium/ebpf/cmd/bpf2go \
//     -cc clang \
//     -cflags "-O2 -g -Wall -Werror -I/usr/include -I/usr/include/x86_64-linux-gnu -D__TARGET_ARCH_x86" \
//     -output-dir RawTpBpf \
//     -output-stem rawtp_bpf \
//     RawTpBpf \
//     ./bpf/raw_tracepoint.bpf.c

var (
	policyFile = flag.String("policy", "./policy.yaml", "Path to policy.yaml")
	// nodeName    = flag.String("nodeName", "", "Kubernetes node name")
	cgroupPath  = flag.String("cgroupPath", "/sys/fs/cgroup", "Cgroup base path")
	logFilePath = flag.String("logFilePath", "./logs", "Log directory base path")
)

func main() {
	flag.Parse()

	// 1) 환경 변수·파라미터 체크
	// if *nodeName == "" {
	// 	log.Fatalf("--nodeName required")
	// }
	if err := os.MkdirAll(*logFilePath, 0755); err != nil {
		log.Fatalf("failed to create log dir: %v", err)
	}

	// 2) Kubernetes client-go InClusterConfig
	// cfg, err := rest.InClusterConfig()
	// if err != nil {
	// 	log.Fatalf("InClusterConfig error: %v", err)
	// }
	// clientset, err := kubernetes.NewForConfig(cfg)
	// if err != nil {
	// 	log.Fatalf("NewForConfig error: %v", err)
	// }

	// // 3) Containerd client
	// containerdClient, err := containerd.New("/run/containerd/containerd.sock")
	// if err != nil {
	// 	log.Fatalf("containerd.New error: %v", err)
	// }
	// defer containerdClient.Close()

	// 4) eBPF 오브젝트 로드 (bpf2go 결과물 사용)
	objs := RawTpBpf.RawTpBpfObjects{}
	if err := RawTpBpf.LoadRawTpBpfObjects(&objs, nil); err != nil {
		log.Fatalf("LoadRawTpBpfObjects: %v", err)
	}
	defer objs.Close()

	// 5) syscall_map 초기화 (syscall 번호→이름 매핑)
	if err := pkg.InitSyscallMap(objs); err != nil {
		log.Printf("InitSyscallMap error: %v", err)
	}

	// 6) BPF 프로그램( tracepoint/raw_syscalls/sys_enter ) attach
	tp, err := link.Tracepoint("raw_syscalls", "sys_enter", objs.RawTpBpfPrograms.SysEnter, nil)
	if err != nil {
		log.Fatalf("AttachTracepoint sys_enter: %v", err)
	}
	defer tp.Close()

	// 7) ringbuf.NewReader 로 링버퍼 열기
	rb, err := ringbuf.NewReader(objs.RawTpBpfMaps.Events1)
	if err != nil {
		log.Fatalf("NewRingBuffer: %v", err)
	}
	defer rb.Close()

	// 8) EventLogger 초기화
	evtLogger, err := pkg.NewEventLogger(100000, *logFilePath)
	if err != nil {
		log.Fatalf("NewEventLogger: %v", err)
	}
	defer evtLogger.Close()

	// 9) ringbuffer 읽는 goroutine 시작
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go consumeRingbuf(ctx, &wg, rb, evtLogger)

	// // 10) fsnotify로 policyFile 모니터링
	// wg.Add(1)
	// go watchPolicyFile(ctx, &wg, *policyFile, &objs)

	// // 11) 초기 policy 적용
	// if err := updatePolicy(ctx, *policyFile, clientset, containerdClient, *nodeName, &objs); err != nil {
	// 	log.Printf("Initial updatePolicy error: %v", err)
	// }

	// 종료 시그널 대기
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("Shutting down...")
	cancel()
	rb.Close() // ringbuffer 닫으면 consumeRingbuf에서 os.ErrClosed 발생
	wg.Wait()
	log.Println("Done.")
}

// consumeRingbuf: ringbuf.Reader로 이벤트 읽어와 EventLogger에 전달
func consumeRingbuf(ctx context.Context, wg *sync.WaitGroup, rb *ringbuf.Reader, logger *pkg.EventLogger) {
	defer wg.Done()

	for {
		record, err := rb.Read()
		if err != nil {
			// ring buffer가 닫혔거나 에러
			if errors.Is(err, os.ErrClosed) {
				return
			}
			log.Printf("ringbuf read err: %v", err)
			continue
		}

		// record.RawSample: []byte
		rawData := record.RawSample
		var e pkg.Event

		// bytes.NewReader로 감싼 뒤 binary.Read
		if err := binary.Read(bytes.NewReader(rawData), binary.LittleEndian, &e); err != nil {
			log.Printf("binary.Read event err: %v", err)
			continue
		}

		// 이제 e에 링버퍼 데이터가 언마샬됨
		logger.AddEvent(e)
	}
}

// watchPolicyFile: fsnotify로 policy.yaml 변경 감지(예시)
// func watchPolicyFile(ctx context.Context, wg *sync.WaitGroup, path string, objs *RawTpBpf.RawTpBpfObjects) {
// 	defer wg.Done()

// 	w, err := fsnotify.NewWatcher()
// 	if err != nil {
// 		log.Printf("fsnotify.NewWatcher error: %v", err)
// 		return
// 	}
// 	defer w.Close()

// 	if err := w.Add(path); err != nil {
// 		log.Printf("fsnotify add path %s: %v", path, err)
// 		return
// 	}

// 	for {
// 		select {
// 		case evt := <-w.Events:
// 			if evt.Op&(fsnotify.Write|fsnotify.Create) != 0 {
// 				log.Printf("policy file changed: %s -> reloading...", evt.Name)
// 				// 실제 재적용 로직(updatePolicy 등)을 호출
// 			}
// 		case werr := <-w.Errors:
// 			log.Printf("fsnotify error: %v", werr)
// 		case <-ctx.Done():
// 			return
// 		}
// 	}
// }

// // updatePolicy: policy.yaml 로드 → raw_tp_policy 컨테이너 필터 → PID/cgroupId → BPF 맵 업데이트
// func updatePolicy(ctx context.Context, policyFile string, clientset *kubernetes.Clientset, ctrd *containerd.Client, nodeName string, objs *RawTpBpf.RawTpBpfObjects) error {
// 	pol, err := pkg.LoadYamlPolicy(policyFile)
// 	if err != nil {
// 		return fmt.Errorf("LoadYamlPolicy: %w", err)
// 	}

// 	// raw_tp_policy=true인 container_name만 수집
// 	var patterns []string
// 	for _, c := range pol.Containers {
// 		if c.RawTpPolicy {
// 			patterns = append(patterns, c.ContainerName)
// 		}
// 	}

// 	// containerd 통해 PID / cgroupId
// 	containers, err := pkg.GetContainerInfosOnNode(ctx, clientset, ctrd, nodeName, patterns, *cgroupPath)
// 	if err != nil {
// 		return fmt.Errorf("GetContainerInfosOnNode: %w", err)
// 	}

// 	// BPF 맵 초기화
// 	if err := pkg.FlushMonitoringMaps(objs); err != nil {
// 		log.Printf("FlushMonitoringMaps error: %v", err)
// 	}

// 	// BPF 맵 업데이트 (PID, cgroupId 추가)
// 	for _, cinfo := range containers {
// 		pidKey := cinfo.Pid
// 		pidVal := uint32(1)
// 		if err := objs.RawTpBpfMaps.ContainerPids.Put(pidKey, pidVal); err != nil {
// 			log.Printf("ContainerPids.Put error: %v", err)
// 		}
// 		cgKey := cinfo.CgroupId
// 		cgVal := uint64(1)
// 		if err := objs.RawTpBpfMaps.ContainerCgroupId.Put(cgKey, cgVal); err != nil {
// 			log.Printf("ContainerCgroupId.Put error: %v", err)
// 		}
// 		log.Printf("Monitor container: ID=%s Name=%s pid=%d cgroupIno=%d",
// 			cinfo.ID, cinfo.Name, cinfo.Pid, cinfo.CgroupId)
// 	}
// 	return nil
// }
