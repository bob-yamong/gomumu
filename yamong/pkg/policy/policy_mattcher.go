package policy

import (
    "fmt"
    "log"
    "regexp"

    "k8s.io/apimachinery/pkg/runtime"
    "k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
    "k8s.io/client-go/tools/cache"

    "github.com/bob-yamong/gomumu/yamong/common"
    "github.com/bob-yamong/gomumu/yamong/pkg/container"
)

var (
    nodeName string
    matchStore *common.MatchStore
    policyFeeder *PolicyFeeder
)

func InitPolicyMatching(n string, f *PolicyFeeder) {
    nodeName = n
    matchStore = common.GetGlobalMatchStore()
    policyFeeder = f

    // Pod 변경 이벤트 핸들러
    container.GetGlobalLister().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
        AddFunc: func(obj interface{}) {
            pd, err := convertToPodDetail(obj)
            if err != nil {
                log.Printf("Pod Add: convert error: %v", err)
                return
            }
            if pd.Spec.NodeName == nodeName {
                matchPodToPolicies(pd)
            }
        },
        UpdateFunc: func(oldObj, newObj interface{}) {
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
            
            if oldPd.Spec.NodeName == nodeName {
                // 이전 Pod의 컨테이너들 삭제
                removePodContainers(oldPd)
            }
            
            if newPd.Spec.NodeName == nodeName {
                // 새로운 Pod의 컨테이너들 매칭
                matchPodToPolicies(newPd)
            }
        },
        DeleteFunc: func(obj interface{}) {
            pd, err := convertToPodDetail(obj)
            if err != nil {
                log.Printf("Pod Delete: convert error: %v", err)
                return
            }
            if pd.Spec.NodeName == nodeName {
                removePodContainers(pd)
            }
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
            continue
        }
        matchStore.RemoveContainer(container.ContainerID)
    }
}

func matchPodToPolicies(pd *common.PodDetail) {
    policies, err := GetGlobalPolicyLister().GetPolicies()
    if err != nil {
        log.Printf("Failed to get policies: %v", err)
        return
    }

    for _, container := range pd.Spec.Containers {
        // ContainerID가 없는 경우 스킵
        if container.ContainerID == "" {
            continue
        }

        matchedPolicies := []string{}

        for _, policy := range policies {
            for _, policyContainer := range policy.Spec.Containers {
                if matched, _ := regexp.MatchString(policyContainer.ContainerName, container.ContainerName); matched {
                    matchedPolicies = append(matchedPolicies, policy.Name)
                    log.Printf("Container '%s' matches policy '%s'", container.ContainerID, policy.Name)
                }
            }
        }

        // 매칭 정보 업데이트 (ContainerID를 키로 사용)
        matchStore.UpdateMatch(container.ContainerID, matchedPolicies)
    }
}

func matchPolicyToAllPods(policy *common.Policy) {
    pods, err := container.GetGlobalLister().GetPodDetails()
    if err != nil {
        log.Printf("Failed to get pods: %v", err)
        return
    }

    for _, pod := range pods {
        if pod.Spec.NodeName != nodeName {
            continue
        }
        for _, container := range pod.Spec.Containers {
            // ContainerID가 없는 경우 스킵
            if container.ContainerID == "" {
                continue
            }
            
            // 현재 매칭 정보 가져오기
            currentMatch := matchStore.GetMatch(container.ContainerID)
            matchedPolicies := []string{}
            if currentMatch != nil {
                matchedPolicies = currentMatch.PolicyKeys
            }

            // 현재 정책에 대한 매칭 확인
            for _, policyContainer := range policy.Spec.Containers {
                if matched, _ := regexp.MatchString(policyContainer.ContainerName, container.ContainerName); matched {
                    if !contains(matchedPolicies, policy.Name) {
                        matchedPolicies = append(matchedPolicies, policy.Name)
                    }
                }
            }

            // 매칭 정보 업데이트
            matchStore.UpdateMatch(container.ContainerID, matchedPolicies)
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
