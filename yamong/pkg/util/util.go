package util

import (
	"fmt"
)

type PolicyKey struct {
	PidNsID uint32
	MntNsID uint32
}

// Reverse map to store container info by namespace IDs
var nsToContainerMap map[PolicyKey]string

func init() {
	nsToContainerMap = make(map[PolicyKey]string)
}

func GetContainerName(pid, mntNS uint32) (string, error) {
	key := PolicyKey{
		PidNsID: pid,
		MntNsID: mntNS,
	}

	if containerInfo, exists := nsToContainerMap[key]; exists {
		return containerInfo, nil
	}

	return "", fmt.Errorf("container not found for PID %d and MNT NS %d", pid, mntNS)
}

// UpdateNamespaceMapping updates the reverse mapping when container matching changes
func UpdateNamespaceMapping(key PolicyKey, podName, containerName string) {
	nsToContainerMap[key] = fmt.Sprintf("%s/%s", podName, containerName)
}

// RemoveNamespaceMapping removes the mapping when container is removed
func RemoveNamespaceMapping(key PolicyKey) {
	delete(nsToContainerMap, key)
}
