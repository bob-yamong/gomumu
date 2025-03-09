package util

import (
	"fmt"
)

type PolicyKey struct {
	PidNsID uint32
	MntNsID uint32
}
type ReverseMapValue struct {
	PodName       string
	ContainerName string
	PodIP         string
	PodNamespace  string
	PodLabels     map[string]string
}

// Reverse map to store container info by namespace IDs
var nsToContainerMap map[PolicyKey]ReverseMapValue

func init() {
	nsToContainerMap = make(map[PolicyKey]ReverseMapValue)
}

func GetContainerInfo(pid, mntNS uint32) (ReverseMapValue, error) {
	key := PolicyKey{
		PidNsID: pid,
		MntNsID: mntNS,
	}

	if containerInfo, exists := nsToContainerMap[key]; exists {
		return containerInfo, nil
	}

	return ReverseMapValue{}, fmt.Errorf("container not found for PID %d and MNT NS %d", pid, mntNS)
}

// UpdateNamespaceMapping updates the reverse mapping when container matching changes
func UpdateNamespaceMapping(key PolicyKey, podName, containerName, podIP string, podNamespace string, podLabels map[string]string) {
	nsToContainerMap[key] = ReverseMapValue{
		PodName:       podName,
		ContainerName: containerName,
		PodIP:         podIP,
		PodNamespace:  podNamespace,
		PodLabels:     podLabels,
	}
}

// RemoveNamespaceMapping removes the mapping when container is removed
func RemoveNamespaceMapping(key PolicyKey) {
	delete(nsToContainerMap, key)
}
