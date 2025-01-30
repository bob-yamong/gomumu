package container

import (
	"sync"
	"k8s.io/client-go/tools/cache"
)

var (
	globalLister *PodDetailLister
	once         sync.Once
)

func GetGlobalLister() *PodDetailLister {
	return globalLister
}

func SetGlobalLister(lister *PodDetailLister) {
	once.Do(func() {
		globalLister = lister
	})
}
func GetGlobalInformer() cache.SharedIndexInformer {
    if globalLister == nil {
        return nil
    }
    return globalLister.Informer()
}