package eBPF

import (
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"unsafe"

	"github.com/cilium/ebpf"
	ringbuf "github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

const (
    MAX_PATH_LENGTH          = 256
    MAX_UID_LIST             = 30
    MAX_POLICIES_PER_CONTAINER = 64
    TASK_COMM_LEN            = 16
)

type PolicyKey struct {
    PidNsID uint32
    MntNsID uint32
}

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

type NetworkPolicy struct {
    IP         uint32
    SubnetMask uint32
    Port       uint16
    Protocol   uint8
    _          [1]byte // explicit padding for 4-byte alignment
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
// The event struct in Go, matching your 'event' definition.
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
    Comm     [16]byte
    Data     bufsK
}

// eBPFObjects will hold references to the eBPF maps/programs after
// loading enforcement.o.
type eBPFObjects struct {
    PolicyMap *ebpf.Map `ebpf:"policy_map"`
    Events    *ebpf.Map `ebpf:"events"`

    // LSM Sections
    BprmCheckSecurity *ebpf.Program `ebpf:"bpf_lsm_bprm_check_security"`
    TaskFixSetuid     *ebpf.Program `ebpf:"bpf_lsm_task_fix_setuid"`
    FileOpen        *ebpf.Program `ebpf:"bpf_lsm_file_open"`
    PathUnlink      *ebpf.Program `ebpf:"bpf_lsm_path_unlink"`
    PathMkdir       *ebpf.Program `ebpf:"bpf_lsm_path_mkdir"`
    PathRename      *ebpf.Program `ebpf:"bpf_lsm_path_rename"`
    InodeCreate     *ebpf.Program `ebpf:"bpf_lsm_inode_create"`
    SocketConnect   *ebpf.Program `ebpf:"bpf_lsm_socket_connect"`
    SocketRecvmsg   *ebpf.Program `ebpf:"bpf_lsm_socket_recvmsg"`
}

func main() {
    // 1. Increase rlimit to allow loading eBPF programs/maps.
    if err := rlimit.RemoveMemlock(); err != nil {
        log.Fatalf("failed to remove memlock limit: %v", err)
    }

    // 2. Load the compiled eBPF object
    obj := eBPFObjects{}
    if err := loadEBPFObjects(&obj, "bpf/enforcement.o"); err != nil {
        log.Fatalf("loading objects: %v", err)
    }
    defer obj.Close()

    // 3. Insert dummy data into policy_map
    k := PolicyKey{PidNsID: 1234, MntNsID: 5678}
    v := PolicyValue{
        NumFilePolicies:    1,
        NumNetworkPolicies: 2,
        NumProcessPolicies: 3,
    }
    if err := obj.PolicyMap.Put(k, v); err != nil {
        log.Fatalf("failed to insert into policy_map: %v", err)
    }
    log.Printf("Inserted dummy policy into policy_map for key=%+v", k)

    // 4. Set up ring buffer to read 'events'
    rd, err := ringbuf.NewReader(obj.Events)
    if err != nil {
        log.Fatalf("failed to open ring buffer: %v", err)
    }
    defer rd.Close()

    // 5. Read events in separate goroutine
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

            // Parse the raw record into our 'Event' struct
            if len(record) < int(unsafe.Sizeof(Event{})) {
                log.Printf("short read: %d bytes", len(record))
                continue
            }

            var e Event
            // A simple way: copy memory from the record into &e
            // Make sure your endianness is correct.
            // Typically, you'll do something like:
            //    binary.Read(buf, binary.LittleEndian, &e)
            // but for speed we can do an unsafe copy:
            copyToEvent(record, &e)

            // Print some interesting fields
            log.Printf("Event: Ts=%d, Comm=%s, EventID=%d, Retval=%d",
                e.Ts,
                bytesToString(e.Comm[:]),
                e.EventID,
                e.Retval,
            )
            // Optionally, show `e.Data`, e.Pid, e.Uid, etc.
        }
    }()

    // 6. (Optional) If you have LSM programs, attach them:
    //    For example, if you had a BPF LSM hook named "bpf_lsm_bprm_check_security":
    // 
    //    link, err := link.AttachLSM(link.LSMOptions{
    //       Program: obj.BprmCheckSecurity,
    //       // ...
    //    })
    //    if err != nil {
    //       log.Fatalf("failed to attach LSM: %v", err)
    //    }
    //    defer link.Close()
    //
    // Note: Requires a kernel >= 5.7 with BPF LSM support.

    // Wait for SIGINT or SIGTERM
    sig := make(chan os.Signal, 1)
    signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
    <-sig

    // Close ring buffer to stop the reading goroutine
    rd.Close()

    // Wait for the goroutine to exit
    <-stop

    log.Println("Exiting...")
}

// loadEBPFObjects loads all eBPF programs/maps in the specified .o file
// into the kernel and populates the provided 'obj' struct.
func loadEBPFObjects(obj *eBPFObjects, path string) error {
    spec, err := ebpf.LoadCollectionSpec(path)
    if err != nil {
        return fmt.Errorf("LoadCollectionSpec: %w", err)
    }

    coll, err := ebpf.NewCollection(spec)
    if err != nil {
        return fmt.Errorf("NewCollection: %w", err)
    }

    // Now coll contains all Programs and Maps. Let's assign them
    // to obj.* based on the ELF map/program sections named "policy_map"
    // and "events". 
    // 
    // Alternatively, you can use the helper: spec.LoadAndAssign(obj, nil)
    // if you've tagged the fields with `ebpf:"<map_name>"`, etc.

    // Example of manual assignment:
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

    return nil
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

// bytesToString converts a null-terminated byte array to Go string.
func bytesToString(b []byte) string {
    n := 0
    for n < len(b) && b[n] != 0 {
        n++
    }
    return string(b[:n])
}
