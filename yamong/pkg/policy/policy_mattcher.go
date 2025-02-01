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

var nodeName string

func InitPolicyMatching(n string) {
    nodeName = n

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
            pd, err := convertToPodDetail(newObj)
            if err != nil {
                log.Printf("Pod Update: convert error: %v", err)
                return
            }
            if pd.Spec.NodeName == nodeName {
                matchPodToPolicies(pd)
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
            pol, err := convertToPolicy(newObj)
            if err != nil {
                log.Printf("Policy Update: convert error: %v", err)
                return
            }
            matchPolicyToAllPods(pol)
        },
    })
}

func matchPodToPolicies(pd *common.PodDetail) {
    policies, err := GetGlobalPolicyLister().GetPolicies()
    if err != nil {
        log.Printf("Failed to get policies: %v", err)
        return
    }

    for _, container := range pd.Spec.Containers {
        matched := false
        for _, policy := range policies {
            for _, policyContainer := range policy.Spec.Containers {
                if matched, _ := regexp.MatchString(policyContainer.ContainerName, container.ContainerName); matched {
                    log.Printf("Container '%s' in pod '%s/%s' matches policy '%s'",
                        container.ContainerName, pd.Spec.Namespace, pd.Spec.PodName, policy.Name)
                    matched = true
                    // 여기에 매칭된 경우의 처리 로직 추가
                }
            }
        }
        if !matched {
            log.Printf("No policy matches for container '%s' in pod '%s/%s'",
                container.ContainerName, pd.Spec.Namespace, pd.Spec.PodName)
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
        if pod.Spec.NodeName != nodeName {
            continue
        }
        for _, container := range pod.Spec.Containers {
            for _, policyContainer := range policy.Spec.Containers {
                if matched, _ := regexp.MatchString(policyContainer.ContainerName, container.ContainerName); matched {
                    log.Printf("Policy '%s' matches container '%s' in pod '%s/%s'",
                        policy.Name, container.ContainerName, pod.Spec.Namespace, pod.Spec.PodName)
                    // 여기에 매칭된 경우의 처리 로직 추가
                }
            }
        }
    }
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
