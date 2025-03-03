/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// EDIT THIS FILE!  THIS IS SCAFFOLDING FOR YOU TO OWN!
// NOTE: json tags are required.  Any new fields you add must have json tags for the fields to be serialized.

// NetworkPolicy defines network policy configuration
type LsmNetworkPolicy struct {
	IP       string   `json:"ip"`
	Port     int      `json:"port"`
	Protocol int      `json:"protocol"`
	Flags    []string `json:"flags"`
	UID      []int    `json:"uid"`
}

// FilePolicy defines file policy configuration
type FilePolicy struct {
	Path  string   `json:"path"`
	Flags []string `json:"flags"`
	UID   []int    `json:"uid"`
}

// ProcessPolicy defines process policy configuration
type ProcessPolicy struct {
	Comm  string   `json:"comm"`
	Flags []string `json:"flags"`
	UID   []int    `json:"uid"`
}

// LsmPolicy defines LSM policy configuration
type LsmPolicy struct {
	File    []FilePolicy       `json:"file"`
	Network []LsmNetworkPolicy `json:"network"`
	Process []ProcessPolicy    `json:"process"`
}

// TracepointPolicy defines tracepoint policy configuration
type TracepointPolicy struct {
	Syscalls []string `json:"syscalls"`
}

// NetworkPolicy defines network policy configuration
type NetworkPolicy struct {
	ProtocolFlags   string `json:"protocol"`
	SrcIP           string `json:"src_ip"`
	DstIP           string `json:"dst_ip"`
	SrcPort         uint16 `json:"src_port"`
	DstPort         uint16 `json:"dst_port"`
	PacketSizeLimit uint16 `json:"packet_size_limit"`
	IsOutgoing      uint8  `json:"outgoing"`
}

// TargetPolicy defines target-specific policy configuration
type TargetPolicy struct {
	LsmPolicies      LsmPolicy        `json:"lsmPolicies"`
	TracepointPolicy TracepointPolicy `json:"tracepointPolicy"`
	NetworkPolicy    []NetworkPolicy  `json:"networkPolicy"`
}

// PolicySpec defines the desired state of Polic식
type PolicySpec struct {
	ApiVersion     string         `json:"apiVersion"`
	Name           string         `json:"name"`
	Classification string         `json:"classification"` // 'pods', 'containers', 'namespace', 'labels'
	TargetName     string         `json:"targetName"`     // regex match target name
	Priority       int            `json:"priority"`       // Lower number means higher priority, default is 3
	Policies       []TargetPolicy `json:"policies"`
}

// PolicyStatus defines the observed state of Policy
type PolicyStatus struct {
	LastAppliedTime *metav1.Time `json:"lastAppliedTime,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status

// Policy is the Schema for the policies API
type Policy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   PolicySpec   `json:"spec,omitempty"`
	Status PolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// PolicyList contains a list of Policy
type PolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Policy `json:"items"`
}

func init() {
	SchemeBuilder.Register(&Policy{}, &PolicyList{})
}
