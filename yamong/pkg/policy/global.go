package policy

import (
	"sync"
	"k8s.io/client-go/tools/cache"
)

var (
	globalPolicyLister *PolicyLister
	once              sync.Once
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
    if globalPolicyLister == nil {  // globalLister -> globalPolicyLister로 수정
        return nil
    }
    return globalPolicyLister.Informer()  // globalLister -> globalPolicyLister로 수정
}