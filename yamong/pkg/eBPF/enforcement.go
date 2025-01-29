package eBPF

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// ---------------------------------------------------------------------
// Constants and struct definitions
// ---------------------------------------------------------------------

const (
    MAX_PATH_LENGTH            = 256
    MAX_UID_LIST               = 30
    MAX_POLICIES_PER_CONTAINER = 64
    TASK_COMM_LEN              = 16
)

type PolicyKey struct {
    PidNsID uint32
    MntNsID uint32
}

// Bitmask flags
const (
    // Generic
    POLICY_AUDIT     = 1 << 27
    POLICY_RECURSIVE = 1 << 28

    // File flags
    POLICY_FILE_READ   = 1 << 0
    POLICY_FILE_WRITE  = 1 << 1
    POLICY_FILE_EXEC   = 1 << 2
    POLICY_FILE_APPEND = 1 << 3
    POLICY_FILE_RENAME = 1 << 4
    POLICY_FILE_DELETE = 1 << 5
    POLICY_FILE_CREATE = 1 << 6

    // Network
    POLICY_NET_CONNECT = 1 << 7
    POLICY_NET_SRC     = 1 << 8
    POLICY_NET_DST     = 1 << 9

    // Process
    POLICY_PROC_FORK   = 1 << 11
    POLICY_PROC_EXEC   = 1 << 12
    POLICY_PROC_KILL   = 1 << 13
    POLICY_PROC_SETUID = 1 << 14
)

// NetworkPolicy matches struct network_policy in your BPF C code
type NetworkPolicy struct {
    IP         uint32
    SubnetMask uint32
    Port       uint16
    Protocol   uint8
    _          [1]byte // padding
    UID        [MAX_UID_LIST]int32
    Flags      uint32
}

// ProcessPolicy ...
type ProcessPolicy struct {
    Comm  [TASK_COMM_LEN]byte
    UID   [MAX_UID_LIST]int32
    Flags uint32
}

// FilePolicy ...
type FilePolicy struct {
    Path  [MAX_PATH_LENGTH]byte
    UID   [MAX_UID_LIST]int32
    Flags uint32
}

// PolicyValue matches struct policy_value
type PolicyValue struct {
    NumFilePolicies    uint32
    NumNetworkPolicies uint32
    NumProcessPolicies uint32
    
    FilePolicies    [MAX_POLICIES_PER_CONTAINER]FilePolicy
    NetworkPolicies [MAX_POLICIES_PER_CONTAINER]NetworkPolicy
    ProcessPolicies [MAX_POLICIES_PER_CONTAINER]ProcessPolicy

    Source [MAX_PATH_LENGTH]byte
}

// The event struct, must match your kernel struct event
type bufsK struct {
    Path   [256]byte
    Source [256]byte
}

type Event struct {
    Ts       uint64
    PidID    uint32
    MntID    uint32
    HostPPid uint32
    HostPid  uint32
    PPid     uint32
    Pid      uint32
    Uid      uint32
    CgroupID uint64
    EventID  int32
    Retval   int64
    Comm     [TASK_COMM_LEN]byte
    Data     bufsK
}

// Holds references to BPF maps and programs loaded from enforcement.bpf.o
type enforcementObjects struct {
	PolicyMap          *ebpf.Map     `ebpf:"policy_map"`
	Events             *ebpf.Map     `ebpf:"events"`
	BprmCheckSecurity  *ebpf.Program `ebpf:"bprm_check_security"`
	TaskFixSetuid      *ebpf.Program `ebpf:"task_fix_setuid"`
	FileOpen           *ebpf.Program `ebpf:"file_open"`
	PathUnlink         *ebpf.Program `ebpf:"path_unlink"`
	PathMkdir          *ebpf.Program `ebpf:"path_mkdir"`
    // PathRename        *ebpf.Program `ebpf:"path_rename"`
	InodeCreate        *ebpf.Program `ebpf:"inode_create"`
	SocketConnect      *ebpf.Program `ebpf:"socket_connect"`
    // SocketRecvmsg     *ebpf.Program `ebpf:"socket_recvmsg"`
}

// Close method to free all resources
func (o *enforcementObjects) Close() error {
	var errs []error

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

	programs := []struct {
		name  string
		prog  *ebpf.Program
	}{
		{"bprm_check_security", o.BprmCheckSecurity},
		{"task_fix_setuid", o.TaskFixSetuid},
		{"file_open", o.FileOpen},
		{"path_unlink", o.PathUnlink},
		{"path_mkdir", o.PathMkdir},
        // {"path_rename", o.PathRename},
		{"inode_create", o.InodeCreate},
		{"socket_connect", o.SocketConnect},
        // {"socket_recvmsg", o.SocketRecvmsg},
	}

	for _, p := range programs {
		if p.prog != nil {
			if err := p.prog.Close(); err != nil {
				errs = append(errs, fmt.Errorf("%s program close: %w", p.name, err))
			}
		}
	}

	return errors.Join(errs...)
}

// ---------------------------------------------------------------------
// LSMEnforcement
// ---------------------------------------------------------------------

type LSMEnforcementManager struct {
	objs   *enforcementObjects
	links  []link.Link
	ring   *ringbuf.Reader
	events chan Event
	quit   chan struct{}
}

func NewLSMEnforcementManager(bpfObjPath string) (*LSMEnforcementManager, error) {
	// 리소스 제한 해제
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("rlimit error: %w", err)
	}

	// eBPF 오브젝트 로드
	spec, err := ebpf.LoadCollectionSpec(bpfObjPath)
	if err != nil {
		return nil, fmt.Errorf("load spec failed: %w", err)
	}

	var objs enforcementObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		return nil, fmt.Errorf("load objects failed: %w", err)
	}

	// LSM 프로그램 연결
	links, err := attachLSMPrograms(&objs)
	if err != nil {
		objs.Close()
		return nil, fmt.Errorf("attach LSM failed: %w", err)
	}

	// 정책 초기화 (예시)
	if err := initPolicy(objs.PolicyMap); err != nil {
		objs.Close()
		return nil, fmt.Errorf("policy init failed: %w", err)
	}

	// 링버퍼 초기화
	ring, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		objs.Close()
		return nil, fmt.Errorf("ringbuf init failed: %w", err)
	}

	mgr := &LSMEnforcementManager{
		objs:   &objs,
		links:  links,
		ring:   ring,
		events: make(chan Event, 1024),
		quit:   make(chan struct{}),
	}

	go mgr.eventLoop()
	return mgr, nil
}

func (m *LSMEnforcementManager) EventsChan() <-chan Event {
	return m.events
}

func (m *LSMEnforcementManager) Close() error {
	close(m.quit)

	var errs []error

	// 링크 해제
	for _, lk := range m.links {
		if err := lk.Close(); err != nil {
			errs = append(errs, fmt.Errorf("link close error: %w", err))
		}
	}

	// 링버퍼 정리
	if err := m.ring.Close(); err != nil {
		errs = append(errs, fmt.Errorf("ringbuf close error: %w", err))
	}

	// eBPF 오브젝트 정리
	if err := m.objs.Close(); err != nil {
		errs = append(errs, fmt.Errorf("objects close error: %w", err))
	}

	return errors.Join(errs...)
}

func attachLSMPrograms(objs *enforcementObjects) ([]link.Link, error) {
	var links []link.Link
	attach := func(prog *ebpf.Program, name string) error {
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

	if err := attach(objs.BprmCheckSecurity, "bprm_check_security"); err != nil {
		return nil, err
	}
	if err := attach(objs.TaskFixSetuid, "task_fix_setuid"); err != nil {
		return nil, err
	}
	if err := attach(objs.FileOpen, "file_open"); err != nil {
		return nil, err
	}
	if err := attach(objs.PathUnlink, "path_unlink"); err != nil {
		return nil, err
	}
	if err := attach(objs.PathMkdir, "path_mkdir"); err != nil {
		return nil, err
	}
	if err := attach(objs.InodeCreate, "inode_create"); err != nil {
		return nil, err
	}
	if err := attach(objs.SocketConnect, "socket_connect"); err != nil {
		return nil, err
	}

	return links, nil
}

func initPolicy(policyMap *ebpf.Map) error {
	// 예제 정책 삽입
	key := PolicyKey{
		PidNsID: 4026532669,
		MntNsID: 4026532666,
	}

	netPol := NetworkPolicy{
		IP:    0x01010101,
		Flags: POLICY_NET_CONNECT | POLICY_NET_DST,
	}

    // sudoPol := ProcessPolicy{
    //     Flags: POLICY_PROC_SETUID,
    // }

	value := PolicyValue{
		NumNetworkPolicies: 1,
		NetworkPolicies:    [MAX_POLICIES_PER_CONTAINER]NetworkPolicy{netPol},
	}

    // value := PolicyValue{
    //     NumProcessPolicies: 1,
    //     ProcessPolicies:    [MAX_POLICIES_PER_CONTAINER]ProcessPolicy{sudoPol},
    // }

	if err := policyMap.Put(key, value); err != nil {
		return fmt.Errorf("policy map put failed: %w", err)
	}

	return nil
}

func (m *LSMEnforcementManager) eventLoop() {
	defer close(m.events)

	for {
		select {
		case <-m.quit:
			return
		default:
			m.ring.SetDeadline(time.Now().Add(100 * time.Millisecond))
			record, err := m.ring.Read()
			if err != nil {
				if errors.Is(err, ringbuf.ErrClosed) {
					return
				}
				continue
			}

			var event Event
			if err := binary.Read(
				bytes.NewReader(record.RawSample),
				binary.LittleEndian,
				&event,
			); err != nil {
				log.Printf("Event parsing error: %v", err)
				continue
			}

			select {
			case m.events <- event:
			case <-m.quit:
				return
			}
		}
	}
}

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------

func bytesToString(b []byte) string {
	n := 0
	for n < len(b) && b[n] != 0 {
		n++
	}
	return string(b[:n])
}