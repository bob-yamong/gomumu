package policy

import (
	"sync"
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
    if globalLister == nil {
        return nil
    }
    return globalLister.Informer()
}