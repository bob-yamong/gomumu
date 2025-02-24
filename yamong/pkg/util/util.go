package util

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/containerd/containerd"
	"github.com/containerd/containerd/namespaces"
)

// GetContainerNameUsingContainerd uses the containerd client to resolve the container name
// given the target PID and mount namespace IDs. It assumes the host's proc filesystem is
// mounted at "/host/proc" and that containerd's socket is available at "/run/containerd/containerd.sock".
func GetContainerNameUsingContainerd(targetPidNS, targetMntNS uint32) (string, error) {
	// Connect to containerd.
	client, err := containerd.New("/run/containerd/containerd.sock")
	if err != nil {
		return "", fmt.Errorf("failed to connect to containerd: %w", err)
	}
	defer client.Close()

	// Use the appropriate namespace; "k8s.io" is typical for Kubernetes.
	ctx := namespaces.WithNamespace(context.Background(), "k8s.io")

	// List containers.
	containers, err := client.Containers(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to list containers: %w", err)
	}

	// Format target namespace strings as they appear in /proc.
	targetPidNsStr := fmt.Sprintf("pid:[%d]", targetPidNS)
	targetMntNsStr := fmt.Sprintf("mnt:[%d]", targetMntNS)

	hostProcDir := "/host/proc"
	for _, container := range containers {
		// Get the container's running task.
		task, err := container.Task(ctx, nil)
		if err != nil {
			continue // skip containers with no running task
		}

		// Get the PID of the container's task.
		pid := task.Pid()
		pidStr := strconv.Itoa(int(pid))

		// Read namespace symlinks from the host's proc filesystem.
		pidNsPath := filepath.Join(hostProcDir, pidStr, "ns", "pid")
		mntNsPath := filepath.Join(hostProcDir, pidStr, "ns", "mnt")

		pidNsVal, err := os.Readlink(pidNsPath)
		if err != nil {
			continue
		}
		mntNsVal, err := os.Readlink(mntNsPath)
		if err != nil {
			continue
		}

		// Check if both namespace values match.
		if pidNsVal == targetPidNsStr && mntNsVal == targetMntNsStr {
			// Retrieve container information.
			info, err := container.Info(ctx)
			if err != nil {
				return "", fmt.Errorf("failed to get container info: %w", err)
			}
			// Use the Kubernetes container name label if available.
			if name, ok := info.Labels["io.kubernetes.container.name"]; ok {
				return name, nil
			}
			// Fallback: return the container ID.
			return container.ID(), nil
		}
	}

	return "", fmt.Errorf("no matching container found for target pid ns %s and mnt ns %s", targetPidNsStr, targetMntNsStr)
}
