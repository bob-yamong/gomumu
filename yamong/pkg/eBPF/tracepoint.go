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
)

//go:embed build/tracepoint.bpf.o
var tpBPFObjects []byte

// tracepointObjects 구조체에 NetDevXmit, NetDevRx 추가
type tracepointObjects struct {
	Rb         *ebpf.Map     `ebpf:"rb"`
	SyscallMap *ebpf.Map     `ebpf:"syscall_map"`
	SysEnter   *ebpf.Program `ebpf:"sys_enter"`
	NetDevXmit *ebpf.Program `ebpf:"trace_net_dev_xmit"`
	NetDevRx   *ebpf.Program `ebpf:"trace_net_dev_rx"`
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
		{"trace_net_dev_rx", o.NetDevRx},
	}

	for _, p := range progs {
		if p.prog != nil {
			if err := p.prog.Close(); err != nil {
				errs = append(errs, fmt.Errorf("%s close: %w", p.name, err))
			}
		}
	}

	return errors.Join(errs...)
}

type TracepointManager struct {
	objs   *tracepointObjects
	link   link.Link       // tracepoint attach 결과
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

	// Attach sys_enter tracepoint
	sysEnterLink, err := link.Tracepoint("raw_syscalls", "sys_enter", objs.SysEnter, nil)
	if err != nil {
		objs.Close()
		return nil, fmt.Errorf("failed to attach sys_enter tracepoint: %w", err)
	}

	// Attach net_dev_xmit tracepoint
	netDevXmitLink, err := link.Tracepoint("net", "net_dev_xmit", objs.NetDevXmit, nil)
	if err != nil {
		sysEnterLink.Close()
		objs.Close()
		return nil, fmt.Errorf("failed to attach net_dev_xmit tracepoint: %w", err)
	}

	// Attach net_dev_rx tracepoint
	netDevRxLink, err := link.Tracepoint("net", "net_dev_rx", objs.NetDevRx, nil)
	if err != nil {
		sysEnterLink.Close()
		netDevXmitLink.Close()
		objs.Close()
		return nil, fmt.Errorf("failed to attach net_dev_rx tracepoint: %w", err)
	}

	// 5) ringbuf 맵 열기, cilium/ebpf의 ringbuf 패키지 사용하여 Reader 객체 생성
	rbReader, err := ringbuf.NewReader(objs.Rb)
	if err != nil {
		sysEnterLink.Close()
		netDevXmitLink.Close()
		netDevRxLink.Close()
		objs.Close()
		return nil, fmt.Errorf("ringbuf.NewReader: %w", err)
	}

	// 6) 매니저 생성
	mgr := &TracepointManager{
		objs:   &objs,
		link:   sysEnterLink, // sys_enter만 기존처럼 저장
		ring:   rbReader,
		events: make(chan []byte, 1024),
		quit:   make(chan struct{}),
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
			m.ring.SetDeadline(time.Now().Add(100 * time.Millisecond))
			rec, err := m.ring.Read()
			if err != nil {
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
	// 고루틴 종료
	close(m.quit)

	var errs []error

	// link detach
	if m.link != nil {
		if err := m.link.Close(); err != nil {
			log.Printf("failed to close link: %v", err)
		}
	}
	// ringbuf 닫기
	if m.ring != nil {
		if err := m.ring.Close(); err != nil {
			log.Printf("failed to close ring: %v", err)
		}
	}
	// eBPF objs(프로그램, 맵) 닫기
	if err := m.objs.Close(); err != nil {
		errs = append(errs, fmt.Errorf("objects close error: %w", err))
		log.Printf("failed to close objects: %v", err)
	}

	return nil
}
