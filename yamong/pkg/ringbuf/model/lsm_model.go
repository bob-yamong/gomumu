package model

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// bufsK: kernel 쪽에서 관리하는 path/source 버퍼
// (enforcement.bpf.c의 struct와 동일해야 함)
type bufsK struct {
    Path   [256]byte
    Source [256]byte
}

// Event: 링버퍼로 전달되는 최종 이벤트 구조체
type LSMEvent struct {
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
    Comm     [16]byte   // TASK_COMM_LEN=16
    Data     bufsK
}

// ExtendedLSMEvent extends LSMEvent with node and container metadata.
type ExtendedLSMEvent struct {
    LSMEvent      LSMEvent `json:"lsmEvent"`
    NodeName      string   `json:"nodeName"`
    ContainerName string   `json:"containerName"`
}

// ParseLSMEvent: ringbuf에서 온 []byte → LSMEvent
func ParseLSMEvent(data []byte) (LSMEvent, error) {
    var evt LSMEvent
    if len(data) < binary.Size(evt) {
        return evt, fmt.Errorf("lsm event data too short")
    }
    buf := bytes.NewReader(data)
    if err := binary.Read(buf, binary.LittleEndian, &evt); err != nil {
        return evt, fmt.Errorf("binary.Read LSMEvent failed: %w", err)
    }
    return evt, nil
}
