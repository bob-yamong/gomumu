package eBPF

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"sync"
	"unsafe"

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
    MAX_UID_LIST               = 10
    MAX_POLICIES_PER_CONTAINER = 10
    TASK_COMM_LEN              = 16
)

type PolicyKey struct {
    PidNsID uint32
    MntNsID uint32
}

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

type NetworkPolicy struct {
    IP         uint32
    SubnetMask uint32
    Port       uint16
    Protocol   uint8
    _          [1]byte // padding
    UID        [MAX_UID_LIST]int32
    Flags      uint32
}

type ProcessPolicy struct {
    Comm  [TASK_COMM_LEN]byte
    UID   [MAX_UID_LIST]int32
    Flags uint32
}

type FilePolicy struct {
    Path  [MAX_PATH_LENGTH]byte
    UID   [MAX_UID_LIST]int32
    Flags uint32
}

type PolicyValue struct {
    NumFilePolicies    uint32
    NumNetworkPolicies uint32
    NumProcessPolicies uint32

    FilePolicies    [MAX_POLICIES_PER_CONTAINER]FilePolicy
    NetworkPolicies [MAX_POLICIES_PER_CONTAINER]NetworkPolicy
    ProcessPolicies [MAX_POLICIES_PER_CONTAINER]ProcessPolicy

    Source [MAX_PATH_LENGTH]byte
}

// Matches 'struct event' in BPF code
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

// ---------------------------------------------------------------------
// eBPFObjects: now includes a reference to the entire Collection
// ---------------------------------------------------------------------

type eBPFObjects struct {
    // Keep the entire collection alive
    Coll *ebpf.Collection

    // BPF Maps
    PolicyMap *ebpf.Map `ebpf:"policy_map"`
    Events    *ebpf.Map `ebpf:"events"`

    // LSM Programs
    BprmCheckSecurity *ebpf.Program `ebpf:"bpf_lsm_bprm_check_security"`
    TaskFixSetuid     *ebpf.Program `ebpf:"bpf_lsm_task_fix_setuid"`
    FileOpen          *ebpf.Program `ebpf:"bpf_lsm_file_open"`
    PathUnlink        *ebpf.Program `ebpf:"bpf_lsm_path_unlink"`
    PathMkdir         *ebpf.Program `ebpf:"bpf_lsm_path_mkdir"`
    InodeCreate       *ebpf.Program `ebpf:"bpf_lsm_inode_create"`
    SocketConnect     *ebpf.Program `ebpf:"bpf_lsm_socket_connect"`
    // More programs if needed
}

// Close frees everything. The crucial piece is closing Coll last.
func (o *eBPFObjects) Close() {
    // Close maps
    if o.PolicyMap != nil {
        o.PolicyMap.Close()
        o.PolicyMap = nil
    }
    if o.Events != nil {
        o.Events.Close()
        o.Events = nil
    }

    // Close LSM programs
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
    if o.InodeCreate != nil {
        o.InodeCreate.Close()
        o.InodeCreate = nil
    }
    if o.SocketConnect != nil {
        o.SocketConnect.Close()
        o.SocketConnect = nil
    }

    // Finally close the Collection, so it doesn't get GC'd early
    if o.Coll != nil {
        o.Coll.Close()
        o.Coll = nil
    }
}

// ---------------------------------------------------------------------
// LSMEnforcement
// ---------------------------------------------------------------------

type LSMEnforcement struct {
    obj   eBPFObjects
    rd    *ringbuf.Reader
    links []link.Link

    stopWG sync.WaitGroup
}

// StartLSMEnforcement loads enforcement.bpf.o, inserts dummy policy, attaches LSM, etc.
func StartLSMEnforcement(objPath string) (*LSMEnforcement, error) {
    // 1. Raise memlock rlimit
    if err := rlimit.RemoveMemlock(); err != nil {
        return nil, fmt.Errorf("failed to remove memlock limit: %v", err)
    }

    // 2. Load eBPF objects (maps + programs)
    var eobjs eBPFObjects
    if err := loadEBPFObjects(&eobjs, objPath); err != nil {
        return nil, err
    }

    // 3. Insert dummy data into policy_map
    k := PolicyKey{
        PidNsID: 4026532657,
        MntNsID: 4026532654,
    }
    var netPol NetworkPolicy
    netPol.IP    = 0x01010101 // 1.1.1.1
    netPol.Flags = POLICY_NET_CONNECT | POLICY_NET_DST

    var policyVal PolicyValue
    policyVal.NumFilePolicies    = 0
    policyVal.NumNetworkPolicies = 1
    policyVal.NumProcessPolicies = 0
    policyVal.NetworkPolicies[0] = netPol

    if err := eobjs.PolicyMap.Put(k, policyVal); err != nil {
        eobjs.Close()
        return nil, fmt.Errorf("failed to put policy: %v", err)
    }
    log.Printf("Inserted dummy policy for key=%+v", k)

    // 4. Open a ring buffer on 'events'
    rd, err := ringbuf.NewReader(eobjs.Events)
    if err != nil {
        eobjs.Close()
        return nil, fmt.Errorf("failed to open ringbuf reader: %v", err)
    }

    enf := &LSMEnforcement{
        obj: eobjs,
        rd:  rd,
    }

    // 5. Start reading ringbuf in background
    enf.stopWG.Add(1)
    go enf.runEventReader()

    // 6. Attach LSM hooks
    enf.links = attachAllLSM(&enf.obj)

    return enf, nil
}

// runEventReader continuously reads ring buffer events, parses them, and logs them.
func (enf *LSMEnforcement) runEventReader() {
    defer enf.stopWG.Done()

    for {
        record, err := enf.rd.Read() // ringbuf.Record
        if err != nil {
            if err == ringbuf.ErrClosed {
                return
            }
            log.Printf("ringbuf read error: %v", err)
            continue
        }

        data := record.RawSample
        if len(data) < int(unsafe.Sizeof(Event{})) {
            log.Printf("short read: got %d bytes, expected %d", len(data), unsafe.Sizeof(Event{}))
            continue
        }

        var e Event
        if err := binary.Read(bytes.NewReader(data), binary.LittleEndian, &e); err != nil {
            log.Printf("Failed to parse event: %v", err)
            continue
        }

        // Log or handle the event
        log.Printf("LSM Event: Ts=%d, Comm=%s, EventID=%d, Retval=%d",
            e.Ts,
            bytesToString(e.Comm[:]),
            e.EventID,
            e.Retval,
        )
    }
}

// Close closes the ring buffer, waits for the goroutine, detaches LSM, closes eBPF objects.
func (enf *LSMEnforcement) Close() {
    if enf.rd != nil {
        enf.rd.Close()
    }
    enf.stopWG.Wait()

    // Detach LSM
    for _, lk := range enf.links {
        lk.Close()
    }
    enf.obj.Close()
}

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------

func loadEBPFObjects(o *eBPFObjects, path string) error {
    spec, err := ebpf.LoadCollectionSpec(path)
    if err != nil {
        return fmt.Errorf("LoadCollectionSpec: %w", err)
    }

    // Create a *ebpf.Collection from the spec
    coll, err := ebpf.NewCollection(spec)
    if err != nil {
        return fmt.Errorf("NewCollection: %w", err)
    }

    // Store the collection so it isn't GC'd
    o.Coll = coll

    // Now assign references
    pm, ok := coll.Maps["policy_map"]
    if !ok {
        return fmt.Errorf("map 'policy_map' not found")
    }
    o.PolicyMap = pm

    ev, ok := coll.Maps["events"]
    if !ok {
        return fmt.Errorf("map 'events' not found")
    }
    o.Events = ev

    o.BprmCheckSecurity = coll.Programs["bpf_lsm_bprm_check_security"]
    o.TaskFixSetuid     = coll.Programs["bpf_lsm_task_fix_setuid"]
    o.FileOpen          = coll.Programs["bpf_lsm_file_open"]
    o.PathUnlink        = coll.Programs["bpf_lsm_path_unlink"]
    o.PathMkdir         = coll.Programs["bpf_lsm_path_mkdir"]
    o.InodeCreate       = coll.Programs["bpf_lsm_inode_create"]
    o.SocketConnect     = coll.Programs["bpf_lsm_socket_connect"]

    // If you have more programs, assign them similarly

    return nil
}

func attachAllLSM(o *eBPFObjects) []link.Link {
    var links []link.Link

    lsmAttach := func(prog *ebpf.Program, name string) {
        if prog == nil {
            return
        }
        lk, err := link.AttachLSM(link.LSMOptions{Program: prog})
        if err != nil {
            log.Printf("Failed to attach %s: %v", name, err)
            return
        }
        log.Printf("Attached LSM program: %s", name)
        links = append(links, lk)
    }

    lsmAttach(o.BprmCheckSecurity, "bpf_lsm_bprm_check_security")
    lsmAttach(o.TaskFixSetuid,     "bpf_lsm_task_fix_setuid")
    lsmAttach(o.FileOpen,          "bpf_lsm_file_open")
    lsmAttach(o.PathUnlink,        "bpf_lsm_path_unlink")
    lsmAttach(o.PathMkdir,         "bpf_lsm_path_mkdir")
    lsmAttach(o.InodeCreate,       "bpf_lsm_inode_create")
    lsmAttach(o.SocketConnect,     "bpf_lsm_socket_connect")
    // Add more if needed

    return links
}

func bytesToString(b []byte) string {
    n := 0
    for n < len(b) && b[n] != 0 {
        n++
    }
    return string(b[:n])
}

// If you prefer unsafe copying instead of binary.Read:
func copyToEvent(record []byte, e *Event) {
    size := int(unsafe.Sizeof(*e))
    copy((*[1 << 30]byte)(unsafe.Pointer(e))[:size:size], record)
}
