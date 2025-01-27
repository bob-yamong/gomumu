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
type eBPFObjects struct {
    PolicyMap *ebpf.Map `ebpf:"policy_map"`
    Events    *ebpf.Map `ebpf:"events"`

    // LSM Programs
    BprmCheckSecurity *ebpf.Program `ebpf:"bpf_lsm_bprm_check_security"`
    TaskFixSetuid     *ebpf.Program `ebpf:"bpf_lsm_task_fix_setuid"`
    FileOpen          *ebpf.Program `ebpf:"bpf_lsm_file_open"`
    PathUnlink        *ebpf.Program `ebpf:"bpf_lsm_path_unlink"`
    PathMkdir         *ebpf.Program `ebpf:"bpf_lsm_path_mkdir"`
    // PathRename        *ebpf.Program `ebpf:"bpf_lsm_path_rename"`
    InodeCreate       *ebpf.Program `ebpf:"bpf_lsm_inode_create"`
    SocketConnect     *ebpf.Program `ebpf:"bpf_lsm_socket_connect"`
    // SocketRecvmsg     *ebpf.Program `ebpf:"bpf_lsm_socket_recvmsg"`
}

// Close method to free all resources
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
    // if o.PathRename != nil {
    //     o.PathRename.Close()
    //     o.PathRename = nil
    // }
    if o.InodeCreate != nil {
        o.InodeCreate.Close()
        o.InodeCreate = nil
    }
    if o.SocketConnect != nil {
        o.SocketConnect.Close()
        o.SocketConnect = nil
    }
    // if o.SocketRecvmsg != nil {
    //     o.SocketRecvmsg.Close()
    //     o.SocketRecvmsg = nil
    // }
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

    // 3. Insert dummy data into policy_map (example)
    //    Adjust as per your logic.
    k := PolicyKey{
        PidNsID: 4026532657, 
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

    // Put an example network policy if needed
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

    // 6. Attach LSM hooks (if you have them)
    // If not, skip
    enf.links = attachAllLSM(&enf.obj)

    return enf, nil
}

// runEventReader continuously reads ring buffer events, parses them, and logs them.
func (enf *LSMEnforcement) runEventReader() {
    defer enf.stopWG.Done()

    for {
        // This returns ringbuf.Record (the *new* API)
        record, err := enf.rd.Read()
        if err != nil {
            if err == ringbuf.ErrClosed {
                // closed, exit loop
                return
            }
            log.Printf("ringbuf read error: %v", err)
            continue
        }

        // record.RawSample is a []byte
        data := record.RawSample

        // Log raw bytes if you want to debug
        // log.Printf("Raw ring buffer data (hex): %x", data)

        // Parse into our Event struct
        if len(data) < int(unsafe.Sizeof(Event{})) {
            log.Printf("short read: got %d bytes, expected %d", len(data), unsafe.Sizeof(Event{}))
            continue
        }

        // Option 1: Using unsafe copy
        // var e Event
        // copyToEvent(data, &e)

        // Option 2: Using encoding/binary
        var e Event
        if err := binary.Read(bytes.NewReader(data), binary.LittleEndian, &e); err != nil {
            log.Printf("Failed to parse event: %v", err)
            continue
        }

        // Print or handle the event
        log.Printf("Parsed event: Ts=%d, Comm=%s, EventID=%d, Retval=%d",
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
    coll, err := ebpf.NewCollection(spec)
    if err != nil {
        return fmt.Errorf("NewCollection: %w", err)
    }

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
    // o.PathRename        = coll.Programs["bpf_lsm_path_rename"]
    o.InodeCreate       = coll.Programs["bpf_lsm_inode_create"]
    o.SocketConnect     = coll.Programs["bpf_lsm_socket_connect"]
    // o.SocketRecvmsg     = coll.Programs["bpf_lsm_socket_recvmsg"]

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
    lsmAttach(o.TaskFixSetuid, "bpf_lsm_task_fix_setuid")
    lsmAttach(o.FileOpen, "bpf_lsm_file_open")
    lsmAttach(o.PathUnlink, "bpf_lsm_path_unlink")
    lsmAttach(o.PathMkdir, "bpf_lsm_path_mkdir")
    // lsmAttach(o.PathRename, "bpf_lsm_path_rename")
    lsmAttach(o.InodeCreate, "bpf_lsm_inode_create")
    lsmAttach(o.SocketConnect, "bpf_lsm_socket_connect")
    // lsmAttach(o.SocketRecvmsg, "bpf_lsm_socket_recvmsg")
    return links
}

// Optionally do an unsafe copy. Or just use binary.Read above.
func copyToEvent(record []byte, e *Event) {
    size := int(unsafe.Sizeof(*e))
    copy((*[1 << 30]byte)(unsafe.Pointer(e))[:size:size], record)
}

// Convert null-terminated byte array to a Go string
func bytesToString(b []byte) string {
    n := 0
    for n < len(b) && b[n] != 0 {
        n++
    }
    return string(b[:n])
}
