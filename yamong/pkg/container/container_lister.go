package container

import (
	"context"

	"fmt"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/yamong/test/common"
)

type PodDetailLister struct {
	nodeName   string
	informer   cache.SharedIndexInformer
	stopCh     chan struct{}
	podDetails sync.Map
}

func NewPodDetailLister(dynClient dynamic.Interface, nodeName string) *PodDetailLister {
	gvr := schema.GroupVersionResource{
		Group:    "watch.yamong.com",
		Version:  "v1alpha1",
		Resource: "poddetails",
	}

	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(dynClient, time.Minute*30, "default", nil)
	informer := factory.ForResource(gvr).Informer()

	lister := &PodDetailLister{
		nodeName: nodeName,
		informer: informer,
		stopCh:   make(chan struct{}),
	}

	informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    lister.handleAdd,
		UpdateFunc: lister.handleUpdate,
		DeleteFunc: lister.handleDelete,
	})

	return lister
}

func (l *PodDetailLister) Start(ctx context.Context) error {
	go l.informer.Run(l.stopCh)
	if !cache.WaitForCacheSync(ctx.Done(), l.informer.HasSynced) {
		return fmt.Errorf("failed to sync cache")
	}
	return nil
}

func (l *PodDetailLister) Stop() {
	close(l.stopCh)
}

func (l *PodDetailLister) handleAdd(obj interface{}) {
	fmt.Printf("Add event received: %T\n", obj)
	l.handlePodDetail(obj)
}

func (l *PodDetailLister) handleUpdate(old, new interface{}) {
	fmt.Printf("Update event received: %T\n", new)
	l.handlePodDetail(new)
}

func (l *PodDetailLister) handleDelete(obj interface{}) {
	fmt.Printf("Delete event received: %T\n", obj)
	if podDetail := l.convertToPodDetail(obj); podDetail != nil {
		l.podDetails.Delete(podDetail.Name)
	}
}

func (l *PodDetailLister) handlePodDetail(obj interface{}) {
	podDetail := l.convertToPodDetail(obj)
	if podDetail == nil {
		fmt.Println("Failed to convert PodDetail")
		return
	}

	fmt.Printf("Handling PodDetail - Name: %s, NodeName: %s, Current Node: %s\n",
		podDetail.Name, podDetail.Spec.NodeName, l.nodeName)

	if podDetail.Spec.NodeName == l.nodeName {
		l.podDetails.Store(podDetail.Name, podDetail)
		fmt.Printf("Stored PodDetail: %s\n", podDetail.Name)
	}
}

func (l *PodDetailLister) convertToPodDetail(obj interface{}) *common.PodDetail {
	unstructuredObj, ok := obj.(*unstructured.Unstructured)
	if !ok {
		fmt.Printf("Failed to convert to *unstructured.Unstructured. Got type: %T\n", obj)
		return nil
	}

	fmt.Printf("Converting PodDetail: %s\n", unstructuredObj.GetName())

	var podDetail common.PodDetail
	err := runtime.DefaultUnstructuredConverter.FromUnstructured(unstructuredObj.Object, &podDetail)
	if err != nil {
		fmt.Printf("Error converting from unstructured: %v\n", err)
		return nil
	}

	fmt.Printf("Successfully converted PodDetail: %s, NodeName: %s\n", 
		podDetail.Name, podDetail.Spec.NodeName)
	return &podDetail
}

//전체
func (l *PodDetailLister) GetPodDetails() []*common.PodDetail {
	var result []*common.PodDetail
	l.podDetails.Range(func(key, value interface{}) bool {
		if pd, ok := value.(*common.PodDetail); ok {
			result = append(result, pd)
		}
		return true
	})
	fmt.Printf("GetPodDetails called, found %d items\n", len(result))
	return result
}

// pod 이름 일치하는 모든 pd
func (l *PodDetailLister) GetPodDetailByPodName(podName string) []*common.PodDetail {
	var results []*common.PodDetail
	l.podDetails.Range(func(key, value interface{}) bool {
		if pd, ok := value.(*common.PodDetail); ok {
			if pd.Spec.PodName == podName {
				results = append(results, pd)
			}
		}
		return true
	})
	return results
}

// pod 이름 + 네임스페이스
func (l *PodDetailLister) GetPodDetailByPodNameAndNamespace(podName, namespace string) []*common.PodDetail {
	var results []*common.PodDetail
	l.podDetails.Range(func(key, value interface{}) bool {
		if pd, ok := value.(*common.PodDetail); ok {
			if pd.Spec.PodName == podName && pd.Spec.Namespace == namespace {
				results = append(results, pd)
			}
		}
		return true
	})
	return results
}

//pod 이름, 레이블
func (l *PodDetailLister) GetPodDetailByPodNameAndLable(podName, labels map[string]string) []*common.PodDetail {
	var results []*common.PodDetail
	l.podDetails.Range(func(key, value interface{}) bool {
		if pd, ok := value.(*common.PodDetail); ok {
			if pd.Spec.PodName == podName {
				labelsMatch := true
				for k, v := range labels {
					if pdValue, exists := pd.Spec.Labels[k]; !exists || pdValue != v {
						labelsMatch = false
						break
					}
				}
				if labelsMatch {
					results = append(results, pd)
				}
			}
		}
		return true
	})
	return results
}

// pod 이름, 네임스페이스, 레이블
func (l *PodDetailLister) GetPodDetailByPodNameAndNamespaceAndLabel(podName, namespace string, labels map[string]string) []*common.PodDetail {
	var results []*common.PodDetail
	l.podDetails.Range(func(key, value interface{}) bool {
		if pd, ok := value.(*common.PodDetail); ok {
			if pd.Spec.PodName == podName && pd.Spec.Namespace == namespace {
				labelsMatch := true
				for k, v := range labels {
					if pdValue, exists := pd.Spec.Labels[k]; !exists || pdValue != v {
						labelsMatch = false
						break
					}
				}
				if labelsMatch {
					results = append(results, pd)
				}
			}
		}
		return true
	})
	return results
}