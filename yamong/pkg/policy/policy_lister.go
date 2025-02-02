package policy

import (
	"context"
	"fmt"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/dynamic/dynamiclister"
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

func (l *PolicyLister) Informer() cache.SharedIndexInformer {
    return l.informer
}