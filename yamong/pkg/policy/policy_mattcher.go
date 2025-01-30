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

    container.GetGlobalLister().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{
        AddFunc:    onPodDetailAdd,
        UpdateFunc: onPodDetailUpdate,
        DeleteFunc: onPodDetailDelete,
    })

    GetGlobalPolicyLister().Informer().AddEventHandler(cache.ResourceEventHandlerFuncs{  // policy. 제거하고 직접 호출
        AddFunc:    onPolicyAdd,
        UpdateFunc: onPolicyUpdate,
        DeleteFunc: onPolicyDelete,
    })
}


func onPodDetailAdd(obj interface{}) {
    pd, err := convertToPodDetail(obj)
    if err != nil {
        log.Printf("onPodDetailAdd: convert error: %v", err)
        return
    }
    if pd.Spec.NodeName != nodeName {
        return
    }
    matchPodToPolicies(pd, "ADD")
}

func onPodDetailUpdate(oldObj, newObj interface{}) {
    pd, err := convertToPodDetail(newObj)
    if err != nil {
        log.Printf("onPodDetailUpdate: convert error: %v", err)
        return
    }
    if pd.Spec.NodeName != nodeName {
        return
    }
    matchPodToPolicies(pd, "UPDATE")
}

func onPodDetailDelete(obj interface{}) {
    pd, err := convertToPodDetail(obj)
    if err != nil {
        log.Printf("onPodDetailDelete: convert error: %v", err)
        return
    }
    log.Printf("PodDetail DELETED: Pod='%s/%s' on node='%s'", pd.Spec.Namespace, pd.Spec.PodName, pd.Spec.NodeName)
}

func onPolicyAdd(obj interface{}) {
    pol, err := convertToPolicy(obj)
    if err != nil {
        log.Printf("onPolicyAdd: convert error: %v", err)
        return
    }
    matchPoliciesToAllPods(pol, "ADD")
}

func onPolicyUpdate(oldObj, newObj interface{}) {
    pol, err := convertToPolicy(newObj)
    if err != nil {
        log.Printf("onPolicyUpdate: convert error: %v", err)
        return
    }
    matchPoliciesToAllPods(pol, "UPDATE")
}

func onPolicyDelete(obj interface{}) {
    pol, err := convertToPolicy(obj)
    if err != nil {
        log.Printf("onPolicyDelete: convert error: %v", err)
        return
    }
    log.Printf("Policy DELETED: '%s'", pol.Name)
}

// matchPodToPolicies: PodDetail 하나가 추가/업데이트되었을 때 모든 Policy와 매칭
func matchPodToPolicies(pd *common.PodDetail, eventType string) {
    ps, err := GetGlobalPolicyLister().GetPolicies()
    if err != nil {
        log.Printf("matchPodToPolicies: failed to get policies: %v", err)
        return
    }
    log.Printf("PodDetail %s: Pod='%s/%s'. Checking policies...", eventType, pd.Spec.Namespace, pd.Spec.PodName)

    for _, c := range pd.Spec.Containers {
        matched := false
        for _, pol := range ps {
            for _, cp := range pol.Spec.Containers {
                if matched, _ := regexp.MatchString(cp.ContainerName, c.ContainerName); matched {
                    log.Printf("  => Matched! Policy='%s' ↔ Pod='%s/%s'(container='%s')",
                        pol.Name, pd.Spec.Namespace, pd.Spec.PodName, c.ContainerName)
                    matched = true
                }
            }
        }
        if !matched {
            log.Printf("  => No policy matched for container '%s'", c.ContainerName)
        }
    }
}

// matchPoliciesToAllPods: Policy 하나가 추가/업데이트되었을 때 현재 노드의 모든 PodDetail과 매칭
func matchPoliciesToAllPods(pol *common.Policy, eventType string) {
    pds, err := container.GetGlobalLister().GetPodDetails()
    if err != nil {
        log.Printf("matchPoliciesToAllPods: failed to get poddetails: %v", err)
        return
    }
    log.Printf("Policy %s: '%s'. Checking all pods on node='%s'...", eventType, pol.Name, nodeName)

    for _, pd := range pds {
        if pd.Spec.NodeName != nodeName {
            continue
        }
        matchedContainers := []string{}
        for _, cinfo := range pd.Spec.Containers {
            for _, cp := range pol.Spec.Containers {
                if matched, _ := regexp.MatchString(cp.ContainerName, cinfo.ContainerName); matched {
                    matchedContainers = append(matchedContainers, cinfo.ContainerName)
                }
            }
        }
        if len(matchedContainers) > 0 {
            log.Printf("  => Policy '%s' applies to Pod '%s/%s': containers = %v",
                pol.Name, pd.Spec.Namespace, pd.Spec.PodName, matchedContainers)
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
