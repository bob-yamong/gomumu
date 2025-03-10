package policy

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/cache"

	"github.com/bob-yamong/gomumu/yamong/common"
	"github.com/bob-yamong/gomumu/yamong/pkg/container"
)

var (
	nodeName   string
	matchStore *common.MatchStore
	lister     *container.PodDetailLister
)

// updateMonitoredDevices: 실제로 network_monitor.go에 있는 업데이트 함수를 호출
func UpdateMonitoredDevices() {
	mdMap := GetMonitoredDevicesMap()
	if mdMap == nil {
		log.Println("[policy_matcher] monitoredDevicesMap is nil - skip update")
		return
	}
	lister := container.GetGlobalLister()
	if lister == nil {
		log.Println("[policy_matcher] GlobalLister is nil - skip update")
		return
	}

	// 맵 갱신
	if err := container.UpdateMonitoredDevicesMap(context.Background(), lister, mdMap); err != nil {
		log.Printf("[policy_matcher] Failed to update monitored_devices: %v", err)
	}
}

func InitPolicyMatching(n string) {
	nodeName = n
	matchStore = common.GetGlobalMatchStore()
	lister = container.GetGlobalLister()

	// Pod 변경 이벤트 핸들러
	container.GetGlobalLister().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			log.Printf("PodDetail Add event received")
			pd, err := convertToPodDetail(obj)
			if err != nil {
				log.Printf("Pod Add: convert error: %v", err)
				return
			}
			log.Printf("Processing new pod: %s/%s", pd.Spec.Namespace, pd.Spec.PodName)
			matchPodToPolicies(pd)
		},
		UpdateFunc: func(oldObj, newObj interface{}) {
			log.Printf("PodDetail Update event received")
			oldPd, err := convertToPodDetail(oldObj)
			if err != nil {
				log.Printf("Pod Update: convert old error: %v", err)
				return
			}
			newPd, err := convertToPodDetail(newObj)
			if err != nil {
				log.Printf("Pod Update: convert new error: %v", err)
				return
			}
			log.Printf("Processing updated pod: %s/%s", newPd.Spec.Namespace, newPd.Spec.PodName)
			removePodContainers(oldPd)
			matchPodToPolicies(newPd)
		},
		DeleteFunc: func(obj interface{}) {
			log.Printf("PodDetail Delete event received")
			pd, err := convertToPodDetail(obj)
			if err != nil {
				// DeleteFunc에서는 캐시된 객체가 삭제된 상태일 수 있으므로 다른 방식으로 처리
				// DeletedFinalStateUnknown 타입 체크
				if deletedState, ok := obj.(cache.DeletedFinalStateUnknown); ok {
					if pd, err = convertToPodDetail(deletedState.Obj); err != nil {
						log.Printf("Pod Delete: failed to convert deleted state: %v", err)
						return
					}
				} else {
					log.Printf("Pod Delete: convert error: %v", err)
					return
				}
			}
			log.Printf("Processing deleted pod: %s/%s", pd.Spec.Namespace, pd.Spec.PodName)
			removePodContainers(pd)
		},
	})

	// Policy 변경 이벤트 핸들러
	GetGlobalPolicyLister().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			pol, err := convertToPolicy(obj)
			if err != nil {
				log.Printf("Policy Add: convert error: %v", err)
				return
			}
			matchPolicyToAllPods(pol)
			UpdateMonitoredDevices() // 필요하다면 정책 변경에도 호출
		},
		UpdateFunc: func(oldObj, newObj interface{}) {
			oldPol, err := convertToPolicy(oldObj)
			if err != nil {
				log.Printf("Policy Update: convert old error: %v", err)
				return
			}
			newPol, err := convertToPolicy(newObj)
			if err != nil {
				log.Printf("Policy Update: convert new error: %v", err)
				return
			}

			UpdateMonitoredDevices() // 필요하다면

			// 이전 정책 제거 후 새로운 정책 매칭
			matchStore.RemovePolicy(oldPol.Name)
			matchPolicyToAllPods(newPol)
		},
		DeleteFunc: func(obj interface{}) {
			pol, err := convertToPolicy(obj)
			if err != nil {
				log.Printf("Policy Delete: convert error: %v", err)
				return
			}
			// 정책 삭제 시 모든 매칭에서 해당 정책 제거
			log.Printf("Removing policy '%s' from all containers", pol.Name)
			matchStore.RemovePolicy(pol.Name)
		},
	})
}

// Pod의 모든 컨테이너 삭제
func removePodContainers(pd *common.PodDetail) {
	for _, containerInfo := range pd.Spec.Containers {
		if containerInfo.ContainerID == "" {
			log.Printf("Skipping container with empty ID in pod %s/%s", pd.Spec.Namespace, pd.Spec.PodName)
			continue
		}
		containerID := parseContainerdID(containerInfo.ContainerID)
		log.Printf("Removing container %s (parsed from %s) from pod %s/%s", containerID, containerInfo.ContainerID, pd.Spec.Namespace, pd.Spec.PodName)
		matchStore.RemoveTarget(containerID)
	}
}

func matchPodToPolicies(pd *common.PodDetail) {
	// 현재 노드의 Pod만 처리
	if pd.Spec.NodeName != nodeName {
		return
	}

	policies, err := GetGlobalPolicyLister().GetPolicies()
	if err != nil {
		log.Printf("Failed to get policies: %v", err)
		return
	}

	for _, containerInfo := range pd.Spec.Containers {
		if containerInfo.ContainerID == "" {
			continue
		}

		containerID := parseContainerdID(containerInfo.ContainerID)
		matchedPolicies := []string{}

		// 정책 매칭
		for _, policy := range policies {
			isMatched := false

			// classification에 따라 다른 매칭 로직 적용
			switch policy.Spec.Classification {
			case "container":
				isMatched = matchTarget(policy.Spec.TargetName, containerInfo.ContainerName)

			case "pod":
				isMatched = matchTarget(policy.Spec.TargetName, pd.Spec.PodName)

			case "namespace":
				isMatched = matchTarget(policy.Spec.TargetName, pd.Spec.Namespace)

			case "labels":
				parts := strings.Split(policy.Spec.TargetName, "=")
				if len(parts) == 2 {
					if value, exists := pd.Spec.Labels[parts[0]]; exists && value == parts[1] {
						isMatched = true
					}
				}
			}

			if isMatched {
				log.Printf("Container '%s' matches policy '%s' (classification: %s, targetName: %s)",
					containerID, policy.Name, policy.Spec.Classification, policy.Spec.TargetName)
				matchedPolicies = append(matchedPolicies, policy.Name)
			}
		}

		if len(matchedPolicies) > 0 || matchStore.GetMatch(containerID) != nil {
			// Add retry logic for getting container PID
			var pid uint32
			var err error
			retries := 3
			retryDelay := time.Second * 2

			for i := 0; i < retries; i++ {
				ctx := context.Background()
				pid, err = lister.GetContainerPID(ctx, containerID)
				if err == nil {
					break
				}
				log.Printf("Attempt %d: Failed to get container PID: %v", i+1, err)
				if i < retries-1 {
					log.Printf("Retrying in %v...", retryDelay)
					time.Sleep(retryDelay)
				}
			}

			if err != nil {
				log.Printf("All attempts to get container PID failed: %v", err)
				continue
			}

			pidNsID, mntNsID, err := container.GetNamespaceIDs(pid)
			if err != nil {
				log.Printf("Failed to get namespace IDs: %v", err)
				continue
			}

			match := &common.TargetPolicyMatch{
				TargetKey:     containerID,
				PolicyKeys:    matchedPolicies,
				LastUpdated:   time.Now(),
				PidNsID:       pidNsID,
				MntNsID:       mntNsID,
				PodName:       pd.Spec.PodName,
				ContainerName: containerInfo.ContainerName,
				PodIP:         pd.Spec.PodIP,
				PodNamespace:  pd.Spec.Namespace,
				PodLabels:     pd.Spec.Labels,
			}

			log.Printf("Creating/Updating match for container '%s' with PID %d, NS IDs: {%d, %d}, PodIP: %s",
				containerID, pid, pidNsID, mntNsID, pd.Spec.PodIP)

			matchStore.UpdateMatch(containerID, match)
		}
	}
}

func matchPolicyToAllPods(policy *common.Policy) {
	podDetails, err := lister.GetPodDetails()
	if err != nil {
		log.Printf("Failed to get pods: %v", err)
		return
	}

	for _, pd := range podDetails {
		for _, containerInfo := range pd.Spec.Containers {
			if containerInfo.ContainerID == "" {
				continue
			}

			containerID := parseContainerdID(containerInfo.ContainerID)
			isMatched := false

			// classification에 따라 다른 매칭 로직 적용
			switch policy.Spec.Classification {
			case "container":
				isMatched = matchTarget(policy.Spec.TargetName, containerInfo.ContainerName)

			case "pod":
				isMatched = matchTarget(policy.Spec.TargetName, pd.Spec.PodName)

			case "namespace":
				isMatched = matchTarget(policy.Spec.TargetName, pd.Spec.Namespace)

			case "labels":
				parts := strings.Split(policy.Spec.TargetName, "=")
				if len(parts) == 2 {
					if value, exists := pd.Spec.Labels[parts[0]]; exists && value == parts[1] {
						isMatched = true
					}
				}
			}

			if isMatched {
				// Get current match info
				currentMatch := matchStore.GetMatch(containerID)
				matchedPolicies := []string{}

				if currentMatch != nil {
					matchedPolicies = currentMatch.PolicyKeys
					// Check if policy is already matched
					if contains(matchedPolicies, policy.Name) {
						continue
					}
					matchedPolicies = append(matchedPolicies, policy.Name)
				} else {
					matchedPolicies = []string{policy.Name}
				}

				// Get namespace IDs if creating new match
				ctx := context.Background()
				pid, err := lister.GetContainerPID(ctx, containerID)
				if err != nil {
					log.Printf("Failed to get container PID: %v", err)
					continue
				}

				pidNsID, mntNsID, err := container.GetNamespaceIDs(pid)
				if err != nil {
					log.Printf("Failed to get namespace IDs: %v", err)
					continue
				}

				// Create or update match
				match := &common.TargetPolicyMatch{
					TargetKey:     containerID,
					PolicyKeys:    matchedPolicies,
					LastUpdated:   time.Now(),
					PidNsID:       pidNsID,
					MntNsID:       mntNsID,
					PodName:       pd.Spec.PodName,
					ContainerName: containerInfo.ContainerName,
					PodIP:         pd.Spec.PodIP,
					PodNamespace:  pd.Spec.Namespace,
					PodLabels:     pd.Spec.Labels,
				}

				log.Printf("Container '%s' matches policy '%s' (classification: %s, targetName: %s), PodIP: %s",
					containerID, policy.Name, policy.Spec.Classification, policy.Spec.TargetName, pd.Spec.PodIP)

				matchStore.UpdateMatch(containerID, match)
			}
		}
	}
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

// matchTarget checks if target matches pattern
// If pattern contains wildcard characters (* or ?), it uses regex matching
// Otherwise, it performs exact string matching
func matchTarget(pattern, target string) bool {
	// Check if pattern contains wildcard characters
	if strings.ContainsAny(pattern, "*?") {
		// Use regex for patterns with wildcards
		regexPattern := "^" + strings.ReplaceAll(strings.ReplaceAll(
			regexp.QuoteMeta(pattern), "\\*", ".*"), "\\?", ".") + "$"
		matched, err := regexp.MatchString(regexPattern, target)
		if err != nil {
			log.Printf("regex match error for pattern '%s' and target '%s': %v", pattern, target, err)
			return false
		}
		return matched
	}

	// Use exact matching for patterns without wildcards
	return pattern == target
}

func convertToPodDetail(obj interface{}) (*common.PodDetail, error) {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return nil, fmt.Errorf("object is not Unstructured")
	}
	pd := &common.PodDetail{}
	err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.UnstructuredContent(), pd)
	return pd, err
}

func convertToPolicy(obj interface{}) (*common.Policy, error) {
	u, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return nil, fmt.Errorf("object is not Unstructured")
	}
	pol := &common.Policy{}
	err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.UnstructuredContent(), pol)
	return pol, err
}

func parseContainerdID(s string) string {
	const prefix = "containerd://"
	if strings.HasPrefix(s, prefix) {
		return strings.TrimPrefix(s, prefix)
	}
	return s
}
