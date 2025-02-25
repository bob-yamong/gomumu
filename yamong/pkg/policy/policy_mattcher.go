package policy

import (
	"fmt"
	"log"
	"regexp"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/cache"

	"github.com/bob-yamong/gomumu/yamong/common"
	"github.com/bob-yamong/gomumu/yamong/pkg/container"
)

var (
	nodeName     string
	matchStore   *common.MatchStore
	policyFeeder *PolicyFeeder
)

func InitPolicyMatching(n string, f *PolicyFeeder) {
	nodeName = n
	matchStore = common.GetGlobalMatchStore()
	policyFeeder = f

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
	for _, container := range pd.Spec.Containers {
		if container.ContainerID == "" {
			log.Printf("Skipping container with empty ID in pod %s/%s", pd.Spec.Namespace, pd.Spec.PodName)
			continue
		}
		containerID := parseContainerdID(container.ContainerID)
		log.Printf("Removing container %s (parsed from %s) from pod %s/%s", containerID, container.ContainerID, pd.Spec.Namespace, pd.Spec.PodName)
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

	for _, container := range pd.Spec.Containers {
		if container.ContainerID == "" {
			continue
		}

		containerID := parseContainerdID(container.ContainerID)
		matchedPolicies := []string{}

		// 정책 매칭
		for _, policy := range policies {
			isMatched := false

			// classification에 따라 다른 매칭 로직 적용
			switch policy.Spec.Classification {
			case "container":
				matched, err := regexp.MatchString(policy.Spec.TargetName, container.ContainerName)
				if err != nil {
					log.Printf("regex match error in containerName '%s': %v", container.ContainerName, err)
					continue
				}
				if matched {
					isMatched = true
				}

			case "pod":
				matched, err := regexp.MatchString(policy.Spec.TargetName, pd.Spec.PodName)
				if err != nil {
					log.Printf("regex match error in podName '%s': %v", pd.Spec.PodName, err)
					continue
				}
				if matched {
					isMatched = true
				}

			case "namespace":
				matched, err := regexp.MatchString(policy.Spec.TargetName, pd.Spec.Namespace)
				if err != nil {
					log.Printf("regex match error in namespace '%s': %v", pd.Spec.Namespace, err)
					continue
				}
				if matched {
					isMatched = true
				}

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
			matchStore.UpdateMatch(containerID, matchedPolicies)
		}
	}
}

func matchPolicyToAllPods(policy *common.Policy) {
	pods, err := container.GetGlobalLister().GetPodDetails()
	if err != nil {
		log.Printf("Failed to get pods: %v", err)
		return
	}

	for _, pod := range pods {
		for _, container := range pod.Spec.Containers {
			if container.ContainerID == "" {
				continue
			}

			containerID := parseContainerdID(container.ContainerID)
			isMatched := false

			// classification에 따라 다른 매칭 로직 적용
			switch policy.Spec.Classification {
			case "container":
				matched, err := regexp.MatchString(policy.Spec.TargetName, container.ContainerName)
				if err != nil {
					log.Printf("regex match error in containerName '%s': %v", container.ContainerName, err)
					continue
				}
				if matched {
					isMatched = true
				}

			case "pod":
				matched, err := regexp.MatchString(policy.Spec.TargetName, pod.Spec.PodName)
				if err != nil {
					log.Printf("regex match error in podName '%s': %v", pod.Spec.PodName, err)
					continue
				}
				if matched {
					isMatched = true
				}

			case "namespace":
				matched, err := regexp.MatchString(policy.Spec.TargetName, pod.Spec.Namespace)
				if err != nil {
					log.Printf("regex match error in namespace '%s': %v", pod.Spec.Namespace, err)
					continue
				}
				if matched {
					isMatched = true
				}

			case "labels":
				parts := strings.Split(policy.Spec.TargetName, "=")
				if len(parts) == 2 {
					if value, exists := pod.Spec.Labels[parts[0]]; exists && value == parts[1] {
						isMatched = true
					}
				}
			}

			if isMatched {
				// 현재 매칭 정보 가져오기
				currentMatch := matchStore.GetMatch(containerID)
				matchedPolicies := []string{}
				if currentMatch != nil {
					matchedPolicies = currentMatch.PolicyKeys
				}

				// 현재 정책이 아직 매칭되지 않았다면 추가
				if !contains(matchedPolicies, policy.Name) {
					matchedPolicies = append(matchedPolicies, policy.Name)
					log.Printf("Container '%s' matches policy '%s' (classification: %s, targetName: %s)",
						containerID, policy.Name, policy.Spec.Classification, policy.Spec.TargetName)
				}

				// 매칭 정보 업데이트
				matchStore.UpdateMatch(containerID, matchedPolicies)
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
