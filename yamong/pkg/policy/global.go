package policy

import (
	"sync"
	"log"
	"k8s.io/client-go/tools/cache"
	"github.com/bob-yamong/gomumu/yamong/common"
)

var (
	globalPolicyLister *PolicyLister
	once               sync.Once
)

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

	policy, err := globalPolicyLister.GetPolicyByName(policyKey)
	if err != nil {
		log.Printf("Failed to get policy by name %s: %v", policyKey, err)
		return nil
	}
	return policy
}
