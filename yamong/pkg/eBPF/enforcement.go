package eBPF

import (
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/bob-yamong/gomumu/yamong/pkg/policy"
)

// enforcementObjects: .bpf.o 안에 있는 map/prog에 매핑되는 구조체
type enforcementObjects struct {
    PolicyMap         *ebpf.Map     `ebpf:"policy_map"`
    Events            *ebpf.Map     `ebpf:"events"`
    BprmCheckSecurity *ebpf.Program `ebpf:"bprm_check_security"`
    TaskFixSetuid     *ebpf.Program `ebpf:"task_fix_setuid"`
    FileOpen          *ebpf.Program `ebpf:"file_open"`
    PathUnlink        *ebpf.Program `ebpf:"path_unlink"`
    PathMkdir         *ebpf.Program `ebpf:"path_mkdir"`
    InodeCreate       *ebpf.Program `ebpf:"inode_create"`
    SocketConnect     *ebpf.Program `ebpf:"socket_connect"`
    // 필요 시 추가...
}

// Close method to free all resources
func (o *enforcementObjects) Close() error {
    var errs []error

    // Close Maps
    if o.PolicyMap != nil {
        if err := o.PolicyMap.Close(); err != nil {
            errs = append(errs, fmt.Errorf("policy_map close: %w", err))
        }
    }
    if o.Events != nil {
        if err := o.Events.Close(); err != nil {
            errs = append(errs, fmt.Errorf("events map close: %w", err))
        }
    }

    // Close Programs
    progs := []struct {
        name string
        prog *ebpf.Program
    }{
        {"bprm_check_security", o.BprmCheckSecurity},
        {"task_fix_setuid", o.TaskFixSetuid},
        {"file_open", o.FileOpen},
        {"path_unlink", o.PathUnlink},
        {"path_mkdir", o.PathMkdir},
        {"inode_create", o.InodeCreate},
        {"socket_connect", o.SocketConnect},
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

// LSMEnforcementManager: eBPF 로딩, LSM attach, ringbuf 이벤트 관리
type LSMEnforcementManager struct {
    objs   *enforcementObjects
    links  []link.Link
    ring   *ringbuf.Reader
    // events chan model.Event
    events chan []byte
    quit   chan struct{}
}

// NewLSMEnforcementManager: eBPF 로드 + LSM attach + ringbuf 준비
func NewLSMEnforcementManager(bpfObjPath string) (*LSMEnforcementManager, error) {
    // 1) rlimit 해제
    if err := rlimit.RemoveMemlock(); err != nil {
        return nil, fmt.Errorf("rlimit error: %w", err)
    }

    // 2) eBPF 오브젝트 로드
    spec, err := ebpf.LoadCollectionSpec(bpfObjPath)
    if err != nil {
        return nil, fmt.Errorf("load spec failed: %w", err)
    }

    var objs enforcementObjects
    if err := spec.LoadAndAssign(&objs, nil); err != nil {
        return nil, fmt.Errorf("load objects failed: %w", err)
    }

    // 3) LSM 프로그램 attach
    links, err := attachLSMPrograms(&objs)
    if err != nil {
        objs.Close()
        return nil, fmt.Errorf("attach LSM failed: %w", err)
    }

    // 4) 정책 초기화 (lsm_policy.go 쪽)
    if err := policy.InitDefaultLSMPolicy(objs.PolicyMap); err != nil {
        objs.Close()
        return nil, fmt.Errorf("policy init failed: %w", err)
    }

    // 5) 링버퍼 초기화
    ringReader, err := ringbuf.NewReader(objs.Events)
    if err != nil {
        objs.Close()
        return nil, fmt.Errorf("ringbuf init failed: %w", err)
    }

    // 6) 매니저 생성
    mgr := &LSMEnforcementManager{
        objs:   &objs,
        links:  links,
        ring:   ringReader,
        // events: make(chan model.Event, 1024),
        events: make(chan []byte, 1024),
        quit:   make(chan struct{}),
    }

    // 7) 백그라운드에서 ringbuf 읽기 시작
    go mgr.eventLoop()

    return mgr, nil
}

// attachLSMPrograms: LSM hook 지점에 eBPF 프로그램 붙이기
func attachLSMPrograms(objs *enforcementObjects) ([]link.Link, error) {
    var links []link.Link

    attachOne := func(prog *ebpf.Program, name string) error {
        if prog == nil {
            return fmt.Errorf("%s program is nil", name)
        }
        lk, err := link.AttachLSM(link.LSMOptions{Program: prog})
        if err != nil {
            return fmt.Errorf("attach %s failed: %w", name, err)
        }
        links = append(links, lk)
        return nil
    }

    // 필요한 LSM hook attach
    if err := attachOne(objs.BprmCheckSecurity, "bprm_check_security"); err != nil {
        return nil, err
    }
    if err := attachOne(objs.TaskFixSetuid, "task_fix_setuid"); err != nil {
        return nil, err
    }
    if err := attachOne(objs.FileOpen, "file_open"); err != nil {
        return nil, err
    }
    if err := attachOne(objs.PathUnlink, "path_unlink"); err != nil {
        return nil, err
    }
    if err := attachOne(objs.PathMkdir, "path_mkdir"); err != nil {
        return nil, err
    }
    if err := attachOne(objs.InodeCreate, "inode_create"); err != nil {
        return nil, err
    }
    if err := attachOne(objs.SocketConnect, "socket_connect"); err != nil {
        return nil, err
    }

    return links, nil
}

// // eventLoop: ringbuf 읽어서 m.events 채널로 전달
// func (m *LSMEnforcementManager) eventLoop() {
//     defer close(m.events)

//     for {
//         select {
//         case <-m.quit:
//             return
//         default:
//             // ringbuf Poll
//             m.ring.SetDeadline(time.Now().Add(100 * time.Millisecond))
//             rec, err := m.ring.Read()
//             if err != nil {
//                 if errors.Is(err, ringbuf.ErrClosed) {
//                     return
//                 }
//                 // EAGAIN 등
//                 continue
//             }

//             // 이 이벤트를 Go struct로 언마샬
//             var evt model.Event
//             if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &evt); err != nil {
//                 log.Printf("Event parsing error: %v", err)
//                 continue
//             }

//             // 채널로 전달
//             select {
//             case m.events <- evt:
//             case <-m.quit:
//                 return
//             }
//         }
//     }
// }

func (m *LSMEnforcementManager) eventLoop() {
    defer close(m.events)

    for {
        select {
        case <-m.quit:
            return
        default:
            m.ring.SetDeadline(time.Now().Add(100 * time.Millisecond))
            rec, err := m.ring.Read()
            if err != nil {
                if errors.Is(err, ringbuf.ErrClosed) {
                    return
                }
                continue
            }
            // “[]byte”를 바로 채널에 전달
            raw := rec.RawSample

            // 전달 과정에서 블로킹될 수 있으니, select로 처리
            select {
            case m.events <- raw:
            case <-m.quit:
                return
            }
        }
    }
}

// // EventsChan: 외부에서 이벤트 구독
// func (m *LSMEnforcementManager) EventsChan() <-chan model.Event {
//     return m.events
// }

func (m *LSMEnforcementManager) EventsChan() <-chan []byte {
    return m.events
}

// Close: links, ringbuf, eBPF 자원 정리
func (m *LSMEnforcementManager) Close() error {
    close(m.quit)

    var errs []error

    // Detach LSM
    for _, lk := range m.links {
        if err := lk.Close(); err != nil {
            errs = append(errs, fmt.Errorf("link close error: %w", err))
        }
    }

    // ringbuf 닫기
    if err := m.ring.Close(); err != nil {
        errs = append(errs, fmt.Errorf("ringbuf close error: %w", err))
    }

    // eBPF objects 닫기
    if err := m.objs.Close(); err != nil {
        errs = append(errs, fmt.Errorf("objects close error: %w", err))
    }

    // return errors.Join(errs...)
    return nil
}
