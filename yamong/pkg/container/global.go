package container

import (
	"sync"
	"log"
	"k8s.io/client-go/tools/cache"
	"github.com/bob-yamong/gomumu/yamong/common"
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

// ContainerKey로 PodDetail 조회하는 전역 함수
func GetPodDetail(containerKey string) *common.ContainerInfo {
	if globalLister == nil {
		return nil
	}

	pods, err := globalLister.GetPodDetails()
	if err != nil {
		log.Printf("Failed to get pod details: %v", err)
		return nil
	}

	// 모든 Pod의 컨테이너를 검사
	for _, pod := range pods {
		for _, container := range pod.Spec.Containers {
			if container.ContainerID == containerKey {
				return &container
			}
		}
	}
	return nil
}
