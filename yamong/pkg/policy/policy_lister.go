package policy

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

type PolicyLister struct {
	informer  cache.SharedIndexInformer
	stopCh    chan struct{}
	policies  sync.Map
}

func NewPolicyLister(dynClient dynamic.Interface) *PolicyLister {
	gvr := schema.GroupVersionResource{
		Group:    "watch.yamong.com",
		Version:  "v1alpha1",
		Resource: "policies",
	}

	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(dynClient, time.Minute*30, "default", nil)
	informer := factory.ForResource(gvr).Informer()

	lister := &PolicyLister{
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

func (l *PolicyLister) Start(ctx context.Context) error {
	go l.informer.Run(l.stopCh)
	if !cache.WaitForCacheSync(ctx.Done(), l.informer.HasSynced) {
		return fmt.Errorf("failed to sync cache")
	}
	return nil
}

func (l *PolicyLister) Stop() {
	close(l.stopCh)
}

func (l *PolicyLister) handleAdd(obj interface{}) {
	l.handlePolicy(obj)
}

func (l *PolicyLister) handleUpdate(old, new interface{}) {
	l.handlePolicy(new)
}

func (l *PolicyLister) handleDelete(obj interface{}) {
	if policy := l.convertToPolicy(obj); policy != nil {
		l.policies.Delete(policy.Name)
	}
}

func (l *PolicyLister) handlePolicy(obj interface{}) {
	policy := l.convertToPolicy(obj)
	if policy == nil {
		return
	}
	l.policies.Store(policy.Name, policy)
}

func (l *PolicyLister) convertToPolicy(obj interface{}) *common.Policy {
	unstructuredObj, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return nil
	}

	var policy common.Policy
	err := runtime.DefaultUnstructuredConverter.FromUnstructured(unstructuredObj.Object, &policy)
	if err != nil {
		return nil
	}

	return &policy
}

func (l *PolicyLister) GetPolicies() []*common.Policy {
	var result []*common.Policy
	l.policies.Range(func(key, value interface{}) bool {
		if policy, ok := value.(*common.Policy); ok {
			result = append(result, policy)
		}
		return true
	})
	return result
}

func (l *PolicyLister) GetPolicyByName(name string) *common.Policy {
	if value, ok := l.policies.Load(name); ok {
		if policy, ok := value.(*common.Policy); ok {
			return policy
		}
	}
	return nil
}

func (l *PolicyLister) GetPoliciesByNamespace(namespace string) []*common.Policy {
	var results []*common.Policy
	l.policies.Range(func(key, value interface{}) bool {
		if policy, ok := value.(*common.Policy); ok {
			if policy.Namespace == namespace {
				results = append(results, policy)
			}
		}
		return true
	})
	return results
}