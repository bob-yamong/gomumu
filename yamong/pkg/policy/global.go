package policy

import (
	"log"
	"sync"

	"github.com/bob-yamong/gomumu/yamong/common"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/cache"

	"github.com/cilium/ebpf"
)

var (
	globalPolicyLister *PolicyLister
	once               sync.Once

	// monitoredDevicesMap을 전역으로 저장
	monitoredDevicesMap *ebpf.Map
	mdOnce              sync.Once
)

// SetMonitoredDevicesMap은 monitored_devices 맵 핸들을 저장합니다.
func SetMonitoredDevicesMap(m *ebpf.Map) {
	mdOnce.Do(func() {
		monitoredDevicesMap = m
	})
}

// GetMonitoredDevicesMap은 저장된 monitored_devices 맵 핸들을 반환합니다.
func GetMonitoredDevicesMap() *ebpf.Map {
	return monitoredDevicesMap
}

func GetGlobalPolicyLister() *PolicyLister {
	return globalPolicyLister
}

func SetGlobalPolicyLister(lister *PolicyLister) {
	once.Do(func() {
		globalPolicyLister = lister
	})
}

func GetGlobalInformer() cache.SharedIndexInformer {
	if globalPolicyLister == nil {
		return nil
	}
	return globalPolicyLister.Informer()
}

// 정책 이름으로 Policy 조회하는 전역 함수
func GetPolicy(policyKey string) *common.Policy {
	if globalPolicyLister == nil {
		return nil
	}

	// default namespace에서 정책 조회
	policy, err := globalPolicyLister.GetPolicyByNamespace("default", policyKey)
	if err != nil {
		log.Printf("Failed to get policy by name %s in default namespace: %v", policyKey, err)
		return nil
	}
	return policy
}

func (l *PolicyLister) GetPolicies() ([]*common.Policy, error) {
	unstructuredList, err := l.lister.List(labels.Everything())
	if err != nil {
		return nil, err
	}

	var policies []*common.Policy
	for _, obj := range unstructuredList {
		policy := &common.Policy{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, policy); err != nil {
			continue
		}
		policies = append(policies, policy)
	}
	return policies, nil
}

func (l *PolicyLister) GetPolicyByName(name string) (*common.Policy, error) {
	obj, err := l.lister.Get(name)
	if err != nil {
		return nil, err
	}

	policy := &common.Policy{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, policy); err != nil {
		return nil, err
	}
	return policy, nil
}

func (l *PolicyLister) GetPoliciesByNamespace(namespace string) ([]*common.Policy, error) {
	// labels.Everything()을 사용하여 모든 정책을 가져온 후 namespace로 필터링
	allPolicies, err := l.GetPolicies()
	if err != nil {
		return nil, err
	}

	var filtered []*common.Policy
	for _, policy := range allPolicies {
		if policy.Namespace == namespace {
			filtered = append(filtered, policy)
		}
	}
	return filtered, nil
}

// PolicyLister에 namespace 기반 조회 메서드 추가
func (l *PolicyLister) GetPolicyByNamespace(namespace, name string) (*common.Policy, error) {
	// namespace/name 형식으로 키 생성
	key := namespace + "/" + name
	obj, err := l.lister.Get(key)
	if err != nil {
		return nil, err
	}

	policy := &common.Policy{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, policy); err != nil {
		return nil, err
	}
	return policy, nil
}
