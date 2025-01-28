package container

import (
	"sync"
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