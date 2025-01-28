package policy

import (
	"context"
	"fmt"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/dynamic/dynamiclister"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/bob-yamong/gomumu/yamong/common"
)

type PolicyLister struct {
    lister    dynamiclister.Lister
    informer  cache.SharedIndexInformer // ← 추가
    stopCh    chan struct{}
}

func NewPolicyLister(dynClient dynamic.Interface) *PolicyLister {
    gvr := schema.GroupVersionResource{
        Group:    "watch.yamong.com",
        Version:  "v1alpha1",
        Resource: "policies",
    }

    factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(dynClient, 0, "default", nil)
    informer := factory.ForResource(gvr).Informer()
    lister := dynamiclister.New(informer.GetIndexer(), gvr)

    return &PolicyLister{
        lister:   lister,
        informer: informer,
        stopCh:   make(chan struct{}),
    }
}

func (l *PolicyLister) Start(ctx context.Context) error {
    go l.informer.Run(l.stopCh)
    if !cache.WaitForCacheSync(ctx.Done(), l.informer.HasSynced) {
        return fmt.Errorf("failed to sync policy cache")
    }
    return nil
}


func (l *PolicyLister) Stop() {
	close(l.stopCh)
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

func (l *PolicyLister) Informer() cache.SharedIndexInformer {
    return l.informer
}