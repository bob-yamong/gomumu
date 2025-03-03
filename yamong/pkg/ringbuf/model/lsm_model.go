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

// LSMEvent: 링버퍼로 전달되는 최종 이벤트 구조체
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
	Comm     [16]byte // TASK_COMM_LEN=16
	Data     bufsK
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

// LSMEventStr is a JSON-friendly representation of LSMEvent with byte arrays converted to strings.
type LSMEventStr struct {
	Ts       uint64 `json:"ts"`
	PidID    uint32 `json:"pid_id"`
	MntID    uint32 `json:"mnt_id"`
	HostPPid uint32 `json:"host_ppid"`
	HostPid  uint32 `json:"host_pid"`
	PPid     uint32 `json:"ppid"`
	Pid      uint32 `json:"pid"`
	Uid      uint32 `json:"uid"`
	CgroupID uint64 `json:"cgroup_id"`
	EventID  int32  `json:"event_id"`
	Retval   int64  `json:"retval"`
	Comm     string `json:"comm"`
	Data     struct {
		Path   string `json:"path"`
		Source string `json:"source"`
	} `json:"data"`
}

// ToStringified converts the LSMEvent into a JSON-friendly LSMEventStr with byte arrays as strings.
func (e LSMEvent) ToStringified() LSMEventStr {
	var es LSMEventStr
	es.Ts = e.Ts
	es.PidID = e.PidID
	es.MntID = e.MntID
	es.HostPPid = e.HostPPid
	es.HostPid = e.HostPid
	es.PPid = e.PPid
	es.Pid = e.Pid
	es.Uid = e.Uid
	es.CgroupID = e.CgroupID
	es.EventID = e.EventID
	es.Retval = e.Retval
	es.Comm = string(bytes.Trim(e.Comm[:], "\x00"))
	es.Data.Path = string(bytes.Trim(e.Data.Path[:], "\x00"))
	es.Data.Source = string(bytes.Trim(e.Data.Source[:], "\x00"))
	return es
}
