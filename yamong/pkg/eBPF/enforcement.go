package eBPF

import (
	"fmt"
	"log"
	"sync"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	ringbuf "github.com/cilium/ebpf/ringbuf"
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

// PolicyKey ...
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

// NetworkPolicy ...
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

// PolicyValue ...
type PolicyValue struct {
    NumFilePolicies    uint32
    NumNetworkPolicies uint32
    NumProcessPolicies uint32

    FilePolicies    [MAX_POLICIES_PER_CONTAINER]FilePolicy
    NetworkPolicies [MAX_POLICIES_PER_CONTAINER]NetworkPolicy
    ProcessPolicies [MAX_POLICIES_PER_CONTAINER]ProcessPolicy

    Source [MAX_PATH_LENGTH]byte
}

// Event matches your struct event in C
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

// eBPFObjects holds references to maps/programs from enforcement.o.
type eBPFObjects struct {
    PolicyMap *ebpf.Map `ebpf:"policy_map"`
    Events    *ebpf.Map `ebpf:"events"`

    // LSM programs
    BprmCheckSecurity *ebpf.Program `ebpf:"bpf_lsm_bprm_check_security"`
    TaskFixSetuid     *ebpf.Program `ebpf:"bpf_lsm_task_fix_setuid"`
    FileOpen          *ebpf.Program `ebpf:"bpf_lsm_file_open"`
    PathUnlink        *ebpf.Program `ebpf:"bpf_lsm_path_unlink"`
    PathMkdir         *ebpf.Program `ebpf:"bpf_lsm_path_mkdir"`
    PathRename        *ebpf.Program `ebpf:"bpf_lsm_path_rename"`
    InodeCreate       *ebpf.Program `ebpf:"bpf_lsm_inode_create"`
    SocketConnect     *ebpf.Program `ebpf:"bpf_lsm_socket_connect"`
    SocketRecvmsg     *ebpf.Program `ebpf:"bpf_lsm_socket_recvmsg"`
}

// Close method cleans up all maps/programs
func (o *eBPFObjects) Close() {
    if o.PolicyMap != nil {
        o.PolicyMap.Close()
        o.PolicyMap = nil
    }
    if o.Events != nil {
        o.Events.Close()
        o.Events = nil
    }

    if o.BprmCheckSecurity != nil {
        o.BprmCheckSecurity.Close()
        o.BprmCheckSecurity = nil
    }
    if o.TaskFixSetuid != nil {
        o.TaskFixSetuid.Close()
        o.TaskFixSetuid = nil
    }
    if o.FileOpen != nil {
        o.FileOpen.Close()
        o.FileOpen = nil
    }
    if o.PathUnlink != nil {
        o.PathUnlink.Close()
        o.PathUnlink = nil
    }
    if o.PathMkdir != nil {
        o.PathMkdir.Close()
        o.PathMkdir = nil
    }
    if o.PathRename != nil {
        o.PathRename.Close()
        o.PathRename = nil
    }
    if o.InodeCreate != nil {
        o.InodeCreate.Close()
        o.InodeCreate = nil
    }
    if o.SocketConnect != nil {
        o.SocketConnect.Close()
        o.SocketConnect = nil
    }
    if o.SocketRecvmsg != nil {
        o.SocketRecvmsg.Close()
        o.SocketRecvmsg = nil
    }
}

// ---------------------------------------------------------------------
// LSMEnforcement struct
// ---------------------------------------------------------------------

type LSMEnforcement struct {
    obj   eBPFObjects
    rd    *ringbuf.Reader
    links []link.Link

    stopWG sync.WaitGroup
}

// StartLSMEnforcement loads the .o file, inserts dummy policy, attaches LSM, reads ringbuf
func StartLSMEnforcement(objPath string) (*LSMEnforcement, error) {
    // 1. Raise rlimit
    if err := rlimit.RemoveMemlock(); err != nil {
        return nil, fmt.Errorf("failed to remove memlock limit: %v", err)
    }

    // 2. Load eBPF object
    var eobjs eBPFObjects
    if err := loadEBPFObjects(&eobjs, objPath); err != nil {
        return nil, fmt.Errorf("loading objects: %v", err)
    }

    // 3. Insert a dummy policy
    k := PolicyKey{
        PidNsID: 4026532667, 
        MntNsID: 4026532654,
    }
    var netPol NetworkPolicy
    netPol.IP = 0x01010101 // 1.1.1.1
    netPol.Flags = POLICY_NET_CONNECT | POLICY_NET_DST

    var policyVal PolicyValue
    policyVal.NumFilePolicies = 0
    policyVal.NumNetworkPolicies = 1
    policyVal.NumProcessPolicies = 0
    policyVal.NetworkPolicies[0] = netPol

    if err := eobjs.PolicyMap.Put(k, policyVal); err != nil {
        eobjs.Close()
        return nil, fmt.Errorf("failed to insert into policy_map: %v", err)
    }
    log.Printf("Inserted dummy network policy for key=%+v", k)

    // 4. Open ring buffer on 'events'
    rd, err := ringbuf.NewReader(eobjs.Events)
    if err != nil {
        eobjs.Close()
        return nil, fmt.Errorf("failed to open ring buffer: %v", err)
    }

    enf := &LSMEnforcement{
        obj: eobjs,
        rd:  rd,
    }

    // 5. Start reading ringbuf in background
    enf.stopWG.Add(1)
    go enf.runEventReader()

    // 6. Attach LSM programs
    enf.links = attachAllLSM(&enf.obj)

    return enf, nil
}

// Close stops the ring buffer, waits for goroutine, detaches LSM, closes eBPF objects.
func (enf *LSMEnforcement) Close() {
    // Stop ring buffer reading
    if enf.rd != nil {
        enf.rd.Close()
    }
    enf.stopWG.Wait()

    // Detach LSM programs
    for _, lk := range enf.links {
        lk.Close()
    }
    // Close eBPF maps/progs
    enf.obj.Close()
}

func (enf *LSMEnforcement) runEventReader() {
    defer enf.stopWG.Done()

    for {
        record, err := enf.rd.Read()
        if err != nil {
            if err == ringbuf.ErrClosed {
                // ringbuf closed
                return
            }
            log.Printf("ringbuf read error: %v", err)
            continue
        }

        // record is a ringbuf.Record.
        data := record.RawSample()

        if len(data) < int(unsafe.Sizeof(Event{})) {
            log.Printf("short read: %d bytes", len(data))
            continue
        }

        var e Event
        copyToEvent(data, &e)

        log.Printf("LSM Event: Ts=%d, Comm=%s, EventID=%d, Retval=%d",
            e.Ts,
            bytesToString(e.Comm[:]),
            e.EventID,
            e.Retval,
        )
    }
}

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------

func loadEBPFObjects(obj *eBPFObjects, path string) error {
    spec, err := ebpf.LoadCollectionSpec(path)
    if err != nil {
        return fmt.Errorf("LoadCollectionSpec: %w", err)
    }

    coll, err := ebpf.NewCollection(spec)
    if err != nil {
        return fmt.Errorf("NewCollection: %w", err)
    }

    pm, ok := coll.Maps["policy_map"]
    if !ok {
        return fmt.Errorf("map 'policy_map' not found")
    }
    obj.PolicyMap = pm

    ev, ok := coll.Maps["events"]
    if !ok {
        return fmt.Errorf("map 'events' not found")
    }
    obj.Events = ev

    obj.BprmCheckSecurity = coll.Programs["bpf_lsm_bprm_check_security"]
    obj.TaskFixSetuid     = coll.Programs["bpf_lsm_task_fix_setuid"]
    obj.FileOpen          = coll.Programs["bpf_lsm_file_open"]
    obj.PathUnlink        = coll.Programs["bpf_lsm_path_unlink"]
    obj.PathMkdir         = coll.Programs["bpf_lsm_path_mkdir"]
    obj.PathRename        = coll.Programs["bpf_lsm_path_rename"]
    obj.InodeCreate       = coll.Programs["bpf_lsm_inode_create"]
    obj.SocketConnect     = coll.Programs["bpf_lsm_socket_connect"]
    obj.SocketRecvmsg     = coll.Programs["bpf_lsm_socket_recvmsg"]

    return nil
}

func attachAllLSM(obj *eBPFObjects) []link.Link {
    var links []link.Link

    lsmAttach := func(prog *ebpf.Program, name string) {
        if prog == nil {
            return
        }
        lk, err := link.AttachLSM(link.LSMOptions{Program: prog})
        if err != nil {
            log.Printf("Failed to attach LSM program %s: %v", name, err)
            return
        }
        log.Printf("Attached LSM program: %s", name)
        links = append(links, lk)
    }

    lsmAttach(obj.BprmCheckSecurity, "bpf_lsm_bprm_check_security")
    lsmAttach(obj.TaskFixSetuid, "bpf_lsm_task_fix_setuid")
    lsmAttach(obj.FileOpen, "bpf_lsm_file_open")
    lsmAttach(obj.PathUnlink, "bpf_lsm_path_unlink")
    lsmAttach(obj.PathMkdir, "bpf_lsm_path_mkdir")
    lsmAttach(obj.PathRename, "bpf_lsm_path_rename")
    lsmAttach(obj.InodeCreate, "bpf_lsm_inode_create")
    lsmAttach(obj.SocketConnect, "bpf_lsm_socket_connect")
    lsmAttach(obj.SocketRecvmsg, "bpf_lsm_socket_recvmsg")

    return links
}

func copyToEvent(record []byte, e *Event) {
    size := int(unsafe.Sizeof(*e))
    copy((*[1 << 30]byte)(unsafe.Pointer(e))[:size:size], record)
}

func bytesToString(b []byte) string {
    n := 0
    for n < len(b) && b[n] != 0 {
        n++
    }
    return string(b[:n])
}
