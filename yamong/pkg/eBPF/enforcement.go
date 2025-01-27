package eBPF

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"unsafe"

	"github.com/cilium/ebpf"
	link "github.com/cilium/ebpf/link"
	ringbuf "github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// ---------------------------------------------------------------------
// Constants and struct definitions
// ---------------------------------------------------------------------

const (
    MAX_PATH_LENGTH          = 256
    MAX_UID_LIST             = 30
    MAX_POLICIES_PER_CONTAINER = 64
    TASK_COMM_LEN            = 16
)

// PolicyKey represents the map key (pid/mnt namespace).
type PolicyKey struct {
    PidNsID uint32
    MntNsID uint32
}

// Bitmask flags, must match those in lsm_map.h
const (
    // Generic
    POLICY_AUDIT      = 1 << 27
    POLICY_RECURSIVE  = 1 << 28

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

// NetworkPolicy matches `struct network_policy` in lsm_map.h
type NetworkPolicy struct {
    IP         uint32
    SubnetMask uint32
    Port       uint16
    Protocol   uint8
    // Explicit 1-byte pad to align the next field to 4 bytes
    _   [1]byte
    UID  [MAX_UID_LIST]int32
    Flags uint32
}

// ProcessPolicy matches `struct process_policy`
type ProcessPolicy struct {
    Comm  [TASK_COMM_LEN]byte
    UID   [MAX_UID_LIST]int32
    Flags uint32
}

// FilePolicy matches `struct file_policy`
type FilePolicy struct {
    Path  [MAX_PATH_LENGTH]byte
    UID   [MAX_UID_LIST]int32
    Flags uint32
}

// PolicyValue matches `struct policy_value`
type PolicyValue struct {
    NumFilePolicies    uint32
    NumNetworkPolicies uint32
    NumProcessPolicies uint32

    FilePolicies    [MAX_POLICIES_PER_CONTAINER]FilePolicy
    NetworkPolicies [MAX_POLICIES_PER_CONTAINER]NetworkPolicy
    ProcessPolicies [MAX_POLICIES_PER_CONTAINER]ProcessPolicy

    Source [MAX_PATH_LENGTH]byte
}

// Event matches `struct event` in your eBPF code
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

// eBPFObjects holds references to maps and LSM programs from enforcement.o.
type eBPFObjects struct {
    // BPF Maps
    PolicyMap *ebpf.Map `ebpf:"policy_map"`
    Events    *ebpf.Map `ebpf:"events"`

    // BPF LSM programs (named for their ELF section)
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

// ---------------------------------------------------------------------
// main function
// ---------------------------------------------------------------------

func main() {
    // 1. Allow our process to lock enough memory for eBPF maps/programs.
    if err := rlimit.RemoveMemlock(); err != nil {
        log.Fatalf("failed to remove memlock limit: %v", err)
    }

    // 2. Load eBPF object from enforcement.o
    obj := eBPFObjects{}
    if err := loadEBPFObjects(&obj, "bpf/enforcement.o"); err != nil {
        log.Fatalf("loading objects: %v", err)
    }
    defer obj.Close()

    // 3. Insert dummy data into policy_map
    k := PolicyKey{
        PidNsID: 4026532667,
        MntNsID: 4026532654,
    }

    var netPol NetworkPolicy

    netPol.IP = 0x01010101 // 1.1.1.1 in big or little end, depending on usage
    netPol.Port = 0        // explicitly set, though it's default zero
    netPol.Protocol = 0    // also zero
    netPol.Flags = POLICY_NET_CONNECT | POLICY_NET_DST

    var v PolicyValue
    v.NumFilePolicies = 0
    v.NumNetworkPolicies = 1
    v.NumProcessPolicies = 0
    v.NetworkPolicies[0] = netPol

    if err := obj.PolicyMap.Put(k, v); err != nil {
        log.Fatalf("failed to insert into policy_map: %v", err)
    }
    log.Printf("Inserted dummy network policy for key=%+v", k)

    // 4. Open a ring buffer reader on the 'events' map
    rd, err := ringbuf.NewReader(obj.Events)
    if err != nil {
        log.Fatalf("failed to open ring buffer: %v", err)
    }
    defer rd.Close()

    // 5. Read events in a separate goroutine
    stop := make(chan struct{})
    go func() {
        defer close(stop)
        for {
            record, err := rd.Read()
            if err != nil {
                if err == ringbuf.ErrClosed {
                    // Reader closed, exit gracefully
                    return
                }
                log.Printf("ringbuf read error: %v", err)
                continue
            }

            if len(record) < int(unsafe.Sizeof(Event{})) {
                log.Printf("short read: %d bytes", len(record))
                continue
            }

            var e Event
            copyToEvent(record, &e)

            // Print some interesting fields
            log.Printf("Event: Ts=%d, Comm=%s, EventID=%d, Retval=%d",
                e.Ts,
                bytesToString(e.Comm[:]),
                e.EventID,
                e.Retval,
            )
        }
    }()

    // 6. Attach LSM programs
    // Requires "github.com/cilium/ebpf/link" and kernel >= 5.7
    attachedLinks := attachAllLSM(&obj)
    defer func() {
        for _, lk := range attachedLinks {
            lk.Close()
        }
    }()

    // 7. Wait for SIGINT or SIGTERM (Ctrl+C) to exit
    sig := make(chan os.Signal, 1)
    signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
    <-sig
    log.Println("Received signal, shutting down...")

    // Stop reading from the ring buffer
    rd.Close()
    <-stop
}

// ---------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------

// loadEBPFObjects loads the eBPF programs/maps from the given .o file.
func loadEBPFObjects(obj *eBPFObjects, path string) error {
    spec, err := ebpf.LoadCollectionSpec(path)
    if err != nil {
        return fmt.Errorf("LoadCollectionSpec: %w", err)
    }

    coll, err := ebpf.NewCollection(spec)
    if err != nil {
        return fmt.Errorf("NewCollection: %w", err)
    }

    // Manually assign maps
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

    // Manually assign LSM programs (optional if you prefer spec.LoadAndAssign)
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

// attachAllLSM attaches all non-nil LSM BPF programs in obj.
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

    // Attach each LSM program if present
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

// copyToEvent copies raw bytes into our 'Event' struct.
func copyToEvent(record []byte, e *Event) {
    // For simplicity, do an unsafe copy:
    size := int(unsafe.Sizeof(*e))
    copy(
        (*[1 << 30]byte)(unsafe.Pointer(e))[:size:size],
        record,
    )
}

// bytesToString converts a null-terminated byte array to a Go string.
func bytesToString(b []byte) string {
    n := 0
    for n < len(b) && b[n] != 0 {
        n++
    }
    return string(b[:n])
}
