package model

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
)

// CurrentTask mirrors the layout of the eBPF struct current_task.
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

// RawTPEvent is the original event structure (formerly TPEvent) with all fields.
type RawTPEvent struct {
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

// ParseTPEvent converts raw byte data into a RawTPEvent.
func ParseTPEvent(data []byte) (RawTPEvent, error) {
	var evt RawTPEvent

	if len(data) < binary.Size(evt) {
		return evt, ErrInvalidData
	}

	reader := bytes.NewReader(data)
	if err := binary.Read(reader, binary.LittleEndian, &evt); err != nil {
		return evt, fmt.Errorf("binary.Read failed: %w", err)
	}

	return evt, nil
}

// TPEvent represents non-network events.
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

	IsEnter uint8
	IsValid uint8
	IsNull  uint8
}

// NetworkEvent represents network-related events.
type NetworkEvent struct {
	Task CurrentTask

	SrcIp      uint32
	DstIp      uint32
	SrcPort    uint16
	DstPort    uint16
	PacketSize uint16
	AddrFamily uint16
	Ipv6Addr   [16]uint8
	Protocol   uint16
	MacSrc     [6]uint8
	MacDst     [6]uint8
	IsOutgoing uint8
}

// Conversion methods from RawTPEvent.
func (e RawTPEvent) ToTPEvent() TPEvent {
	return TPEvent{
		Task:           e.Task,
		Ret:            e.Ret,
		Args:           e.Args,
		ArgS32:         e.ArgS32,
		ArgU32:         e.ArgU32,
		ArgS64:         e.ArgS64,
		ArgU64:         e.ArgU64,
		ArgStr:         e.ArgStr,
		ArgStr2:        e.ArgStr2,
		FilesystemType: e.FilesystemType,
		IsEnter:        e.IsEnter,
		IsValid:        e.IsValid,
		IsNull:         e.IsNull,
	}
}

func (e RawTPEvent) ToNetworkEvent() NetworkEvent {
	return NetworkEvent{
		Task:       e.Task,
		SrcIp:      e.SrcIp,
		DstIp:      e.DstIp,
		SrcPort:    e.SrcPort,
		DstPort:    e.DstPort,
		PacketSize: e.PacketSize,
		AddrFamily: e.AddrFamily,
		Ipv6Addr:   e.Ipv6Addr,
		Protocol:   e.Protocol,
		MacSrc:     e.MacSrc,
		MacDst:     e.MacDst,
		IsOutgoing: e.IsOutgoing,
	}
}

// TPEventStr is a JSON-friendly representation of TPEvent.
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
}

func (e TPEvent) ToStringified() TPEventStr {
	var ts TPEventStr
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
	return ts
}

// NetworkEventStr is a JSON-friendly representation of NetworkEvent.
type NetworkEventStr struct {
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
	SrcIp      string `json:"src_ip"`
	DstIp      string `json:"dst_ip"`
	SrcPort    uint16 `json:"src_port"`
	DstPort    uint16 `json:"dst_port"`
	PacketSize uint16 `json:"packet_size"`
	AddrFamily uint16 `json:"addr_family"`
	Ipv6Addr   string `json:"ipv6_addr"`
	Protocol   uint16 `json:"protocol"`
	MacSrc     string `json:"mac_src"`
	MacDst     string `json:"mac_dst"`
	IsOutgoing uint8  `json:"is_outgoing"`
}

func (e NetworkEvent) ToStringified() NetworkEventStr {
	var ns NetworkEventStr
	ns.Task.Count = e.Task.Count
	ns.Task.Timestamp = e.Task.Timestamp
	ns.Task.SyscallNr = e.Task.SyscallNr
	ns.Task.CgroupID = e.Task.CgroupID
	ns.Task.PidNamespace = e.Task.PidNamespace
	ns.Task.MntNamespace = e.Task.MntNamespace
	ns.Task.PPid = e.Task.PPid
	ns.Task.Pid = e.Task.Pid
	ns.Task.Tid = e.Task.Tid
	ns.Task.Uid = e.Task.Uid
	ns.Task.Gid = e.Task.Gid
	ns.Task.Comm = string(bytes.Trim(e.Task.Comm[:], "\x00"))

	ns.SrcIp = net.IPv4(byte(e.SrcIp), byte(e.SrcIp>>8), byte(e.SrcIp>>16), byte(e.SrcIp>>24)).String()
	ns.DstIp = net.IPv4(byte(e.DstIp), byte(e.DstIp>>8), byte(e.DstIp>>16), byte(e.DstIp>>24)).String()
	ns.SrcPort = e.SrcPort
	ns.DstPort = e.DstPort
	ns.PacketSize = e.PacketSize
	ns.AddrFamily = e.AddrFamily
	ns.Ipv6Addr = string(bytes.Trim(e.Ipv6Addr[:], "\x00"))
	ns.Protocol = e.Protocol
	ns.MacSrc = string(bytes.Trim(e.MacSrc[:], "\x00"))
	ns.MacDst = string(bytes.Trim(e.MacDst[:], "\x00"))
	ns.IsOutgoing = e.IsOutgoing
	return ns
}

// ParseError is a simple error type for parse failures.
type ParseError struct {
	Msg string
}

func (e *ParseError) Error() string { return e.Msg }

var ErrInvalidData = &ParseError{"invalid ringbuf data size"}
