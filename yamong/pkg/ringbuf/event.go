package ringbuf

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// CurrentTask: eBPF의 struct current_task와 동일한 레이아웃
type CurrentTask struct {
    Count        uint64
    Timestamp    uint64
    SyscallNr    int32
    EventID      int32
    CgroupID     uint64
    PidNamespace uint32
    MntNamespace uint32
    PPid         uint32
    Pid          uint32
    Tid          uint32
    Uid          uint32
    Gid          uint32
    Comm         [16]byte
    Syscall      [16]byte
}

// EventT: eBPF의 struct event_t와 동일한 레이아웃
type EventT struct {
    Task CurrentTask

    Ret   int64
    Args  [6]uint64

    ArgS32 [6]int32
    ArgU32 [6]uint32
    ArgS64 [6]int64
    ArgU64 [6]uint64

    ArgStr         [256]byte
    ArgStr2        [256]byte
    FilesystemType [32]byte

    // bool 3개를 uint8로 받음
    IsEnter uint8
    IsValid uint8
    IsNull  uint8
    // 정렬 맞추기용 pad
    Pad1 uint8

    Ip         uint32
    Port       uint16
    AddrFamily uint16
    Ipv6Addr   [16]byte
}

// parseEvent: ringbuf에서 수신한 RawData([]byte)를 EventT 구조체로 변환
func parseEvent(data []byte) (EventT, error) {
    var evt EventT

    // 길이 검사
    if len(data) < binary.Size(evt) {
        return evt, ErrInvalidData
    }

    // LittleEndian 방식으로 구조체를 언마샬
    reader := bytes.NewReader(data)
    if err := binary.Read(reader, binary.LittleEndian, &evt); err != nil {
        return evt, fmt.Errorf("binary.Read failed: %w", err)
    }

    return evt, nil
}

// ParseError: 단순 예시
type ParseError struct {
    Msg string
}
func (e *ParseError) Error() string { return e.Msg }

// ErrInvalidData: 파싱 실패 오류
var ErrInvalidData = &ParseError{"invalid ringbuf data size"}
