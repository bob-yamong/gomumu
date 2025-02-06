package policy

import (
	"fmt"

	"github.com/cilium/ebpf"
)

const (
    MAX_PATH_LENGTH            = 256
    MAX_UID_LIST               = 30
    MAX_POLICIES_PER_CONTAINER = 32

    // Bitmask flags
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

type FilePolicy struct {
    Path  [MAX_PATH_LENGTH]byte
    UID   [MAX_UID_LIST]int32
    Flags uint32
}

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
    Comm  [16]byte
    UID   [MAX_UID_LIST]int32
    Flags uint32
}

// LSMPolicyValue: 한 컨테이너(Pid/Mnt NS)에 대한 LSM 정책
type LSMPolicyValue struct {
    NumFilePolicies    uint32
    NumNetworkPolicies uint32
    NumProcessPolicies uint32

    FilePolicies    [MAX_POLICIES_PER_CONTAINER]FilePolicy
    NetworkPolicies [MAX_POLICIES_PER_CONTAINER]NetworkPolicy
    ProcessPolicies [MAX_POLICIES_PER_CONTAINER]ProcessPolicy

    Source [MAX_PATH_LENGTH]byte
}

// InitDefaultLSMPolicy: 예시로 policyMap에 임의 정책 넣기
func InitDefaultLSMPolicy(policyMap *ebpf.Map) error {
    if policyMap == nil {
        return fmt.Errorf("policyMap is nil")
    }

    key := PolicyKey{
        PidNsID: 4026532780,
        MntNsID: 4026532777,
    }
    netPol := NetworkPolicy{
        IP:    0x01010101, // 1.1.1.1
        Flags: POLICY_NET_CONNECT | POLICY_NET_DST,
    }

    value := LSMPolicyValue{
        NumFilePolicies:    0,
        NumNetworkPolicies: 1,
        NumProcessPolicies: 0,

        FilePolicies:    [MAX_POLICIES_PER_CONTAINER]FilePolicy{},
        NetworkPolicies:    [MAX_POLICIES_PER_CONTAINER]NetworkPolicy{netPol},
        ProcessPolicies: [MAX_POLICIES_PER_CONTAINER]ProcessPolicy{},

        Source: [MAX_PATH_LENGTH]byte{},
    }

    if err := policyMap.Put(key, value); err != nil {
        return fmt.Errorf("policy map put failed: %w", err)
    }
    return nil
}
