package container

import (
	"context"
	"fmt"
	"log"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/dynamic/dynamiclister"
	"k8s.io/client-go/tools/cache"

	"github.com/containerd/containerd"
)

type PodDetailLister struct {
	nodeName string
	lister   dynamiclister.Lister
	informer cache.SharedIndexInformer
	stopCh   chan struct{}
	client   *containerd.Client
}

func NewPodDetailLister(dynClient dynamic.Interface, nodeName string) (*PodDetailLister, error) {
	gvr := schema.GroupVersionResource{
		Group:    "watch.yamong.com",
		Version:  "v1alpha1",
		Resource: "poddetails",
	}

	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(dynClient, 0, "", nil)
	informer := factory.ForResource(gvr).Informer()
	lister := dynamiclister.New(informer.GetIndexer(), gvr)

	// containerd 클라이언트 초기화
	// containerdClient, err := containerd.New("/containerd/containerd.sock")
	containerdClient, err := containerd.New("/var/snap/microk8s/common/run/containerd.sock")
	if err != nil {
		return nil, fmt.Errorf("failed to create containerd client: %v", err)
	}

	return &PodDetailLister{
		nodeName: nodeName,
		lister:   lister,
		informer: informer,
		stopCh:   make(chan struct{}),
		client:   containerdClient,
	}, nil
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
	if l.client != nil {
		if err := l.client.Close(); err != nil {
			log.Printf("failed to close containerd client: %v", err)
		}
	}
}

func (l *PodDetailLister) Informer() cache.SharedIndexInformer {
	return l.informer
}

func (l *PodDetailLister) GetContainerPID(ctx context.Context, containerID string) (uint32, error) {
	return GetPidFromContainerd(ctx, l.client, containerID)
}
