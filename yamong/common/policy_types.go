package common

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type LsmNetworkPolicy struct {
	IP       string   `json:"ip"`
	Port     int      `json:"port"`
	Protocol int      `json:"protocol"`
	Flags    []string `json:"flags"`
	UID      []int    `json:"uid"`
}

type FilePolicy struct {
	Path  string   `json:"path"`
	Flags []string `json:"flags"`
	UID   []int    `json:"uid"`
}

type ProcessPolicy struct {
	Comm  string   `json:"comm"`
	Flags []string `json:"flags"`
	UID   []int    `json:"uid"`
}

type LsmPolicy struct {
	File       []FilePolicy       `json:"file"`
	LsmNetwork []LsmNetworkPolicy `json:"network"`
	Process    []ProcessPolicy    `json:"process"`
}

type TracepointPolicy struct {
	Syscalls []string `json:"syscalls"`
}

type NetworkPolicy struct {
	ProtocolFlags   uint32 // 4 bytes
	SrcIP           uint32 // 4 bytes
	DstIP           uint32 // 4 bytes
	SrcPort         uint16 // 2 bytes
	DstPort         uint16 // 2 bytes
	PacketSizeLimit uint16 // 2 bytes
	IsOutgoing      uint8  // 1 byte
}

type TargetPolicy struct {
	LsmPolicies      LsmPolicy        `json:"lsmPolicies"`
	TracepointPolicy TracepointPolicy `json:"tracepointPolicy"`
	NetworkPolicy    []NetworkPolicy  `json:"networkPolicy"`
}

type PolicySpec struct {
	ApiVersion     string         `json:"apiVersion"`
	Name           string         `json:"name"`
	Classification string         `json:"classification"`
	TargetName     string         `json:"targetName"`
	Priority       int            `json:"priority"`
	Policies       []TargetPolicy `json:"policies"`
}

type PolicyStatus struct {
	LastAppliedTime *metav1.Time `json:"lastAppliedTime,omitempty"`
}

type Policy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   PolicySpec   `json:"spec,omitempty"`
	Status PolicyStatus `json:"status,omitempty"`
}

type PolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Policy `json:"items"`
}
