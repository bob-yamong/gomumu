package container

import (
	"context"
	"fmt"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/dynamic/dynamiclister"
	"k8s.io/client-go/tools/cache"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/bob-yamong/gomumu/yamong/common"
)

type PodDetailLister struct {
	nodeName string
	lister   dynamiclister.Lister
	informer cache.SharedIndexInformer
	stopCh   chan struct{}
}

func NewPodDetailLister(dynClient dynamic.Interface, nodeName string) *PodDetailLister {
	gvr := schema.GroupVersionResource{
		Group:    "watch.yamong.com",
		Version:  "v1alpha1",
		Resource: "poddetails",
	}

	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(dynClient, 0, "", nil)
	informer := factory.ForResource(gvr).Informer()
	lister := dynamiclister.New(informer.GetIndexer(), gvr)

	return &PodDetailLister{
		nodeName: nodeName,
		lister:   lister,
		informer: informer,
		stopCh:   make(chan struct{}),
	}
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

func (l *PodDetailLister) GetPodDetails() ([]*common.PodDetail, error) {
	unstructuredList, err := l.lister.List(labels.Everything())
	if err != nil {
		return nil, err
	}

	var results []*common.PodDetail
	for _, obj := range unstructuredList {
		podDetail := &common.PodDetail{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, podDetail); err != nil {
			continue
		}
		// 현재 노드의 PodDetail만 필터링
		if podDetail.Spec.NodeName == l.nodeName {
			results = append(results, podDetail)
		}
	}
	return results, nil
}

func (l *PodDetailLister) GetPodDetailByPodName(podName string) ([]*common.PodDetail, error) {
	allPods, err := l.GetPodDetails()
	if err != nil {
		return nil, err
	}

	var results []*common.PodDetail
	for _, pd := range allPods {
		if pd.Spec.PodName == podName {
			results = append(results, pd)
		}
	}
	return results, nil
}

func (l *PodDetailLister) GetPodDetailByPodNameAndNamespace(podName, namespace string) ([]*common.PodDetail, error) {
	allPods, err := l.GetPodDetails()
	if err != nil {
		return nil, err
	}

	var results []*common.PodDetail
	for _, pd := range allPods {
		if pd.Spec.PodName == podName && pd.Spec.Namespace == namespace {
			results = append(results, pd)
		}
	}
	return results, nil
}

func (l *PodDetailLister) GetPodDetailByPodNameAndLabel(podName string, labels map[string]string) ([]*common.PodDetail, error) {
	allPods, err := l.GetPodDetails()
	if err != nil {
		return nil, err
	}

	var results []*common.PodDetail
	for _, pd := range allPods {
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
	return results, nil
}

func (l *PodDetailLister) GetPodDetailByPodNameAndNamespaceAndLabel(podName, namespace string, labels map[string]string) ([]*common.PodDetail, error) {
	allPods, err := l.GetPodDetails()
	if err != nil {
		return nil, err
	}

	var results []*common.PodDetail
	for _, pd := range allPods {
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
	return results, nil
}

func (l *PodDetailLister) Informer() cache.SharedIndexInformer {
    return l.informer
}