package model

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
)

// CurrentTask: eBPF의 struct current_task와 동일한 레이아웃
type CurrentTask struct {
	Count        uint64
	Timestamp    uint64
	SyscallNr    int32
	CgroupID     uint64
	PidNamespace uint32
	MntNamespace uint32
	PPid         uint32
	Pid          uint32
	Tid          uint32
	Uid          uint32
	Gid          uint32
	Comm         [16]byte
}

// TPEvent: eBPF의 struct event_t와 동일한 레이아웃
type TPEvent struct {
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
	IsEnter        uint8
	IsValid        uint8
	IsNull         uint8
	IsNetworkEvent uint8

	SrcIp         uint32
	DstIp         uint32
	SrcPort       uint16
	DstPort       uint16
	PacketSize    uint16
	AddrFamily    uint16
	Ipv6Addr      [16]uint8
	Protocol      uint16
	MacSrc        [6]uint8
	MacDst        [6]uint8
	IsOutgoing    uint8
}

// ParseTPEvent: ringbuf에서 수신한 RawData([]byte)를 Event 구조체로 변환
func ParseTPEvent(data []byte) (TPEvent, error) {
	var evt TPEvent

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

// TPEventStr is a JSON-friendly representation of TPEvent with byte arrays converted to strings.
type TPEventStr struct {
	Task struct {
		Count        uint64 `json:"count"`
		Timestamp    uint64 `json:"timestamp"`
		SyscallNr    int32  `json:"syscall_nr"`
		CgroupID     uint64 `json:"cgroup_id"`
		PidNamespace uint32 `json:"pid_namespace"`
		MntNamespace uint32 `json:"mnt_namespace"`
		PPid         uint32 `json:"ppid"`
		Pid          uint32 `json:"pid"`
		Tid          uint32 `json:"tid"`
		Uid          uint32 `json:"uid"`
		Gid          uint32 `json:"gid"`
		Comm         string `json:"comm"`
	} `json:"task"`
	Ret            int64     `json:"ret"`
	Args           [6]uint64 `json:"args"`
	ArgS32         [6]int32  `json:"arg_s32"`
	ArgU32         [6]uint32 `json:"arg_u32"`
	ArgS64         [6]int64  `json:"arg_s64"`
	ArgU64         [6]uint64 `json:"arg_u64"`
	ArgStr         string    `json:"arg_str"`
	ArgStr2        string    `json:"arg_str2"`
	FilesystemType string    `json:"filesystem_type"`
	IsEnter        uint8     `json:"is_enter"`
	IsValid        uint8     `json:"is_valid"`
	IsNull         uint8     `json:"is_null"`
	IsNetworkEvent uint8     `json:"is_network_event"`
	SrcIp          string    `json:"src_ip"`
	DstIp          string    `json:"dst_ip"`
	SrcPort        uint16    `json:"src_port"`
	DstPort        uint16    `json:"dst_port"`
	PacketSize     uint16    `json:"packet_size"`
	AddrFamily     uint16    `json:"addr_family"`
	Ipv6Addr       string    `json:"ipv6_addr"`
	Protocol       uint16    `json:"protocol"`
	MacSrc         string    `json:"mac_src"`
	MacDst         string    `json:"mac_dst"`
	IsOutgoing     uint8     `json:"is_outgoing"`
}

// ToStringified converts the TPEvent into a JSON-friendly TPEventStr with byte arrays as strings.
func (e TPEvent) ToStringified() TPEventStr {
	var ts TPEventStr

	// Convert Task fields
	ts.Task.Count = e.Task.Count
	ts.Task.Timestamp = e.Task.Timestamp
	ts.Task.SyscallNr = e.Task.SyscallNr
	ts.Task.CgroupID = e.Task.CgroupID
	ts.Task.PidNamespace = e.Task.PidNamespace
	ts.Task.MntNamespace = e.Task.MntNamespace
	ts.Task.PPid = e.Task.PPid
	ts.Task.Pid = e.Task.Pid
	ts.Task.Tid = e.Task.Tid
	ts.Task.Uid = e.Task.Uid
	ts.Task.Gid = e.Task.Gid
	ts.Task.Comm = string(bytes.Trim(e.Task.Comm[:], "\x00"))

	// Convert TPEvent fields
	ts.Ret = e.Ret
	ts.Args = e.Args
	ts.ArgS32 = e.ArgS32
	ts.ArgU32 = e.ArgU32
	ts.ArgS64 = e.ArgS64
	ts.ArgU64 = e.ArgU64
	ts.ArgStr = string(bytes.Trim(e.ArgStr[:], "\x00"))
	ts.ArgStr2 = string(bytes.Trim(e.ArgStr2[:], "\x00"))
	ts.FilesystemType = string(bytes.Trim(e.FilesystemType[:], "\x00"))
	ts.IsEnter = e.IsEnter
	ts.IsValid = e.IsValid
	ts.IsNull = e.IsNull
	ts.IsNetworkEvent = e.IsNetworkEvent
	ts.SrcIp = net.IPv4(byte(e.SrcIp), byte(e.SrcIp>>8), byte(e.SrcIp>>16), byte(e.SrcIp>>24)).String()
	ts.DstIp = net.IPv4(byte(e.DstIp), byte(e.DstIp>>8), byte(e.DstIp>>16), byte(e.DstIp>>24)).String()
	ts.SrcPort = e.SrcPort
	ts.DstPort = e.DstPort
	ts.PacketSize = e.PacketSize
	ts.AddrFamily = e.AddrFamily
	ts.Ipv6Addr = string(bytes.Trim(e.Ipv6Addr[:], "\x00"))
	ts.Protocol = e.Protocol
	ts.MacSrc = string(bytes.Trim(e.MacSrc[:], "\x00"))
	ts.MacDst = string(bytes.Trim(e.MacDst[:], "\x00"))
	ts.IsOutgoing = e.IsOutgoing

	return ts
}
