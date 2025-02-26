package eBPF

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"time"

	_ "embed"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	// "github.com/bob-yamong/gomumu/yamong/pkg/policy"
)

//go:embed build/tracepoint.bpf.o
var tpBPFObjects []byte

// tracepointObjects: eBPF 프로그램 내 map/prog에 매핑되는 구조체
type tracepointObjects struct {
	Rb         *ebpf.Map     `ebpf:"rb"`
	SyscallMap *ebpf.Map     `ebpf:"syscall_map"`
	NetworkMap *ebpf.Map     `ebpf:"network_map"`
	SysEnter   *ebpf.Program `ebpf:"sys_enter"`
	NetDevXmit *ebpf.Program `ebpf:"trace_net_dev_xmit"`
	// NetifRxSkb   *ebpf.Program `ebpf:"netif_receive_skb"` // 다른 길을 찾아야됨
}



// Close method to free all resources
func (o *tracepointObjects) Close() error {
	var errs []error

	// Close Maps
	if o.SyscallMap != nil {
		if err := o.SyscallMap.Close(); err != nil {
			errs = append(errs, fmt.Errorf("syscall_map close: %w", err))
		}
	}
	if o.NetworkMap != nil { 
		if err := o.NetworkMap.Close(); err != nil {
			errs = append(errs, fmt.Errorf("network_map close: %w", err))
		}
	}
	if o.Rb != nil {
		if err := o.Rb.Close(); err != nil {
			errs = append(errs, fmt.Errorf("rb map close: %w", err))
		}
	}

	// Close Programs
	progs := []struct {
		name string
		prog *ebpf.Program
	}{
		{"sys_enter", o.SysEnter},
		{"trace_net_dev_xmit", o.NetDevXmit}, 
		// {"netif_receive_skb", o.NetifRxSkb},   
	}

	for _, p := range progs {
		if p.prog != nil {
			if err := p.prog.Close(); err != nil {
				errs = append(errs, fmt.Errorf("%s close: %w", p.name, err))
			}
		}
	}

	// errors.Join( ... )는 Go 1.20+에서 사용 가능
	return errors.Join(errs...)
}

type TracepointManager struct {
	objs   *tracepointObjects
	link   link.Link       // tracepoint attach 결과
	xmitlnk link.Link       // network tp attach 결과
	// rxlnk   link.Link       // network tp attach 결과 (주석)
	ring   *ringbuf.Reader // ringbuf reader
	events chan []byte
	quit   chan struct{}
}

func (m *TracepointManager) Objs() *tracepointObjects {
	return m.objs
}

func NewTracepointManager(path string) (*TracepointManager, error) {
	// tpBPFObjects 바이트 슬라이스를 사용하여 BPF 프로그램 로드
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(tpBPFObjects))
	if err != nil {
		return nil, fmt.Errorf("failed to load spec: %w", err)
	}

	// 2) 로드한 spec -> tracepointObjects
	var objs tracepointObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		return nil, fmt.Errorf("failed to load and assign: %w", err)
	}

	// 3-1) "raw_syscalls:sys_enter" tracepoint에 attach
	if objs.SysEnter.Type() != ebpf.TracePoint {
		// 혹시 모를 타입 검사
		return nil, fmt.Errorf("program is not TracePoint type: %s", objs.SysEnter.Type())
	}

	lnk, err := link.Tracepoint("raw_syscalls", "sys_enter", objs.SysEnter, nil)
	if err != nil {
		// attach 실패 시 자원 해제
		if err := objs.Close(); err != nil {
			log.Printf("Error closing objects: %v", err)
		}
		return nil, fmt.Errorf("failed to attach tracepoint: %w", err)
	}

	// 3-2) "net:net_dev_xmit" tracepoint에 attach
	if objs.NetDevXmit.Type() != ebpf.TracePoint {
		return nil, fmt.Errorf("program is not TracePoint type: %s", objs.NetDevXmit.Type())
	}

	xmitlnk, err := link.Tracepoint("net", "net_dev_xmit", objs.NetDevXmit, nil)
	if err != nil {
		lnk.Close()
		objs.Close()
		return nil, fmt.Errorf("failed to attach net_dev_xmit tracepoint: %w", err)
	}

	// 3-3 "netif_receive_skb" tracepoint에 attach
	// if objs.NetifRxSkb.Type() != ebpf.TracePoint {
	// 	 return nil, fmt.Errorf("program is not TracePoint type: %s", objs.NetifRxSkb.Type())
	// }

	// rxLink, err := link.Tracepoint("net", "netif_receive_skb", objs.NetifRxSkb, nil) // 주석 처리
	// if err != nil {
	// 	lnk.Close()
	// 	xmitLink.Close()
	// 	objs.Close()
	// 	return nil, fmt.Errorf("failed to attach netif_receive_skb tracepoint: %w", err)
	// }

	// 4-1) 시스템 정책 초기화 (policy.go 쪽)
	// if err := policy.InitDefaultTPPolicy(objs.SyscallMap); err != nil {
	// 	objs.Close()
	// 	return nil, fmt.Errorf("policy init failed: %w", err)
	// }
	// 4-2) 네트워크 정책 초기화 (policy.go 쪽)
	// if err := policy.InitDefaultNetworkPolicy(objs.NetworkMap); err != nil {
	// 	objs.Close()
	// 	return nil, fmt.Errorf("policy init failed: %w", err)
	// }

	
	// 5) ringbuf 맵 열기, cilium/ebpf의 ringbuf 패키지 사용하여 Reader 객체 생성
	rbReader, err := ringbuf.NewReader(objs.Rb)
	if err != nil {
		lnk.Close()
		xmitlnk.Close()
		// rxlnk.Close() 
		objs.Close()
		return nil, fmt.Errorf("ringbuf.NewReader: %w", err)
	}

	// 6) 매니저 생성
	mgr := &TracepointManager{
		objs:           &objs,
		link:           lnk,
		xmitlnk: 		xmitlnk,
		// rxlnk:   		rxlnk,
		ring:           rbReader,
		events:         make(chan []byte, 1024),
		quit:           make(chan struct{}),
	}

	// 별도 고루틴에서 ringbuf를 계속 읽기
	go mgr.run()

	return mgr, nil
}

// run: ringbuf -> events 채널을 통해 다른 곳에서 ringbuf 데이터를 소비하도록 전달
func (m *TracepointManager) run() {
	defer close(m.events)
	for {
		select {
		case <-m.quit:
			return
		default:
			// cilium/ebpf: NewReader를 호출할 때 ReaderOptions를 넘길 수 있는데, PollTimeout 값을 지정하지 않으면 기본 타임아웃(1초)으로 동작
			// CPU 부하 방지를 위해 PollTimeout을 설정 가능 (예: setDeadline, 현재 100ms)
			m.ring.SetDeadline(time.Now().Add(100 * time.Millisecond))
			// 이러한 기능 덕분에 EAGAIN일 때 continue로 반복해서 CPU를 태우는 busy loop 방지가 됨
			rec, err := m.ring.Read()
			if err != nil {
				// EAGAIN 등 에러면 재시도
				continue
			}
			m.events <- rec.RawSample
		}
	}
}

// m.events 채널을 외부에서 읽을 수 있도록 하는 함수 -> 외부에서 mgr.EventsChan()을 호출하면 이벤트 데이터를 받을 수 있음
func (m *TracepointManager) EventsChan() <-chan []byte {
	return m.events
}

func (m *TracepointManager) Close() error {
    // 1️) 고루틴 종료
    close(m.quit)

    var errs []error

    // 2) 트레이스포인트 링크 해제
    if m.link != nil {
        if err := m.link.Close(); err != nil {
            errs = append(errs, fmt.Errorf("failed to close link: %w", err))
        }
    }
    if m.xmitlnk != nil {
        if err := m.xmitlnk.Close(); err != nil {
            errs = append(errs, fmt.Errorf("failed to close net_dev_xmit link: %w", err))
        }
    }
// if m.rxLink != nil { // 주석 처리
// 	if err := m.rxLink.Close(); err != nil {
// 		errs = append(errs, fmt.Errorf("failed to close netif_receive_skb link: %w", err))
// 	}
// }


    // 3) ringbuf 해제
    if m.ring != nil {
        if err := m.ring.Close(); err != nil {
            errs = append(errs, fmt.Errorf("failed to close ringbuf: %w", err))
        }
    }

    // 4) eBPF objs 해제
    if err := m.objs.Close(); err != nil {
        errs = append(errs, fmt.Errorf("objects close error: %w", err))
    }

    //오류가 있다면 반환
    return errors.Join(errs...)
}
