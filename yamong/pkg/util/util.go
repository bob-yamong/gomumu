package util

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// GetContainerName searches the host's proc filesystem (mounted at "/host/proc")
// for a process with matching pid and mount namespaces. It returns a container
// identifier (or name) if found.
func GetContainerName(targetPidNS, targetMntNS uint32) (string, error) {
	// Convert numeric namespace IDs to the expected string format.
	targetPidNsStr := fmt.Sprintf("pid:[%d]", targetPidNS)
	targetMntNsStr := fmt.Sprintf("mnt:[%d]", targetMntNS)

	// Use the host's proc directory mounted at /host/proc.
	hostProcDir := "/host/proc"
	procEntries, err := os.ReadDir(hostProcDir)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", hostProcDir, err)
	}

	for _, entry := range procEntries {
		if !entry.IsDir() {
			continue
		}
		pid := entry.Name()
		// Skip non-numeric directories.
		if _, err := strconv.Atoi(pid); err != nil {
			continue
		}

		pidNsPath := filepath.Join(hostProcDir, pid, "ns", "pid")
		mntNsPath := filepath.Join(hostProcDir, pid, "ns", "mnt")

		pidNsVal, err := os.Readlink(pidNsPath)
		if err != nil {
			continue
		}
		mntNsVal, err := os.Readlink(mntNsPath)
		if err != nil {
			continue
		}
		if pidNsVal == targetPidNsStr && mntNsVal == targetMntNsStr {
			// If namespaces match, read the cgroup file to try to extract container info.
			cgroupPath := filepath.Join(hostProcDir, pid, "cgroup")
			data, err := os.ReadFile(cgroupPath)
			if err != nil {
				continue
			}
			containerID := parseContainerID(string(data))
			if containerID != "" {
				return containerID, nil
			}
		}
	}
	return "", fmt.Errorf("container not found for target pid ns %s and mnt ns %s", targetPidNsStr, targetMntNsStr)
}

// parseContainerID is a placeholder for extracting a container identifier from the cgroup data.
// You will need to adapt this depending on whether you use Docker, containerd, etc.
func parseContainerID(cgroupData string) string {
	lines := strings.Split(cgroupData, "\n")
	for _, line := range lines {
		if strings.Contains(line, "docker") || strings.Contains(line, "cri-containerd") {
			parts := strings.Split(line, "/")
			if len(parts) > 0 {
				candidate := parts[len(parts)-1]
				if len(candidate) >= 12 { // Docker container IDs are at least 12 characters.
					return candidate
				}
			}
		}
	}
	return ""
}
