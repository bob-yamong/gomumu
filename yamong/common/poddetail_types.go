package common

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type ContainerInfo struct {
	ContainerName string `json:"containerName,omitempty"`
	ContainerID   string `json:"containerID,omitempty"`

	PIDNamespace   string `json:"pidNamespace,omitempty"`
	MountNamespace string `json:"mountNamespace,omitempty"`
	CgroupID       string `json:"cgroupID,omitempty"`
}

type PodDetailSpec struct {
	NodeName   string            `json:"nodeName,omitempty"`
	PodName    string            `json:"podName,omitempty"`
	Containers []ContainerInfo   `json:"containers,omitempty"`
	Namespace  string            `json:"namespace,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	PodIP      string            `json:"podIP,omitempty"`
}

type PodDetailStatus struct {
	LastUpdateTime *metav1.Time `json:"lastUpdateTime,omitempty"`
}

type PodDetail struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   PodDetailSpec   `json:"spec,omitempty"`
	Status PodDetailStatus `json:"status,omitempty"`
}

type PodDetailList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []PodDetail `json:"items"`
}
