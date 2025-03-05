package controller

import (
	"context"
	"reflect"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	watchv1alpha1 "github.com/bob-yamong/gomumu/operator/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

//+kubebuilder:rbac:groups=watch.yamong.com,resources=poddetails,verbs=get;list;watch;create;update;patch;delete
//+kubebuilder:rbac:groups=watch.yamong.com,resources=poddetails/status,verbs=get;update;patch
//+kubebuilder:rbac:groups=watch.yamong.com,resources=poddetails/finalizers,verbs=update
//+kubebuilder:rbac:groups="",resources=pods,verbs=get;list;watch

type PodDetailReconciler struct {
	client.Client
	Scheme *runtime.Scheme
}

func (r *PodDetailReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	logger.Info("Starting reconciliation", "namespace", req.Namespace, "name", req.Name)

	var pod corev1.Pod
	if err := r.Get(ctx, req.NamespacedName, &pod); err != nil {
		if errors.IsNotFound(err) {
			logger.Info("Pod not found, checking if CR needs to be deleted", "namespace", req.Namespace, "name", req.Name)
			crName := req.Namespace + "--" + req.Name
			var existingCR watchv1alpha1.PodDetail
			crKey := types.NamespacedName{
				Name:      crName,
				Namespace: "default",
			}
			if getErr := r.Get(ctx, crKey, &existingCR); getErr == nil {
				if delErr := r.Delete(ctx, &existingCR); delErr != nil {
					logger.Error(delErr, "Failed to delete PodDetail when Pod was deleted", "CR", crName)
				}
			}
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	logger.Info("Pod found", "podIP", pod.Status.PodIP, "phase", pod.Status.Phase)

	containers := make([]watchv1alpha1.ContainerInfo, 0, len(pod.Status.ContainerStatuses))
	for _, cs := range pod.Status.ContainerStatuses {
		containers = append(containers, watchv1alpha1.ContainerInfo{
			ContainerName: cs.Name,
			ContainerID:   cs.ContainerID,
		})
		logger.V(1).Info("Container status", "name", cs.Name, "id", cs.ContainerID, "ready", cs.Ready)
	}

	crName := pod.Namespace + "--" + pod.Name

	var podDetail watchv1alpha1.PodDetail
	err := r.Get(ctx, types.NamespacedName{
		Name:      crName,
		Namespace: "default",
	}, &podDetail)
	updated := false

	if err != nil && errors.IsNotFound(err) {
		logger.Info("Creating new PodDetail CR", "name", crName, "podIP", podDetail.Spec.PodIP)
		podDetail = watchv1alpha1.PodDetail{
			ObjectMeta: metav1.ObjectMeta{
				Name:      crName,
				Namespace: "default",
			},
			Spec: watchv1alpha1.PodDetailSpec{
				NodeName:   pod.Spec.NodeName,
				PodName:    pod.Name,
				Containers: containers,
				Namespace:  pod.Namespace,
				Labels:     pod.Labels,
				PodIP:      "0",
			},
			Status: watchv1alpha1.PodDetailStatus{
				LastUpdateTime: &metav1.Time{Time: time.Now()},
			},
		}
		if createErr := r.Create(ctx, &podDetail); createErr != nil {
			if errors.IsAlreadyExists(createErr) {
				logger.Info("PodDetail CR already exists, will update in next reconciliation", "CRName", crName)
				return ctrl.Result{Requeue: true}, nil
			}
			logger.Error(createErr, "Failed to create PodDetail CR")
			return ctrl.Result{}, createErr
		}
		logger.Info("PodDetail CR created", "CRName", crName)

	} else if err != nil {
		return ctrl.Result{}, err
	} else {
		logger.Info("Updating existing PodDetail CR", "name", crName, "currentPodIP", podDetail.Spec.PodIP, "newPodIP", pod.Status.PodIP)
		if podDetail.Spec.NodeName != pod.Spec.NodeName {
			logger.Info("NodeName changed", "old", podDetail.Spec.NodeName, "new", pod.Spec.NodeName)
			podDetail.Spec.NodeName = pod.Spec.NodeName
			updated = true
		}
		if !reflect.DeepEqual(podDetail.Spec.Containers, containers) {
			podDetail.Spec.Containers = containers
			updated = true
		}
		if podDetail.Spec.Namespace != pod.Namespace {
			podDetail.Spec.Namespace = pod.Namespace
			updated = true
		}
		if !reflect.DeepEqual(podDetail.Spec.Labels, pod.Labels) {
			podDetail.Spec.Labels = pod.Labels
			updated = true
		}
		if pod.Status.PodIP != "" {
			logger.Info("Updating PodIP", "old", podDetail.Spec.PodIP, "new", pod.Status.PodIP)
			podDetail.Spec.PodIP = pod.Status.PodIP
			updated = true
		}
	}

	if updated {
		logger.Info("Updating PodDetail CR with changes", "name", crName)
		podDetail.Status.LastUpdateTime = &metav1.Time{Time: time.Now()}
		if updateErr := r.Update(ctx, &podDetail); updateErr != nil {
			logger.Error(updateErr, "Failed to update PodDetail CR")
			return ctrl.Result{}, updateErr
		}
		logger.Info("PodDetail CR updated", "CRName", crName)
	}

	if pod.Status.PodIP == "" {
		logger.Info("Pod IP not yet assigned, requeueing", "name", pod.Name)
		return ctrl.Result{RequeueAfter: time.Second * 5}, nil
	}

	return ctrl.Result{}, nil
}

func (r *PodDetailReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&corev1.Pod{}).
		WithEventFilter(predicate.Funcs{
			UpdateFunc: func(e event.UpdateEvent) bool {
				oldPod, ok1 := e.ObjectOld.(*corev1.Pod)
				newPod, ok2 := e.ObjectNew.(*corev1.Pod)
				logger := log.FromContext(context.Background())

				if !ok1 || !ok2 {
					logger.Info("Pod type assertion failed")
					return true
				}

				logger.V(1).Info("Pod update event",
					"name", newPod.Name,
					"oldIP", oldPod.Status.PodIP,
					"newIP", newPod.Status.PodIP,
					"oldPhase", oldPod.Status.Phase,
					"newPhase", newPod.Status.Phase)

				if oldPod.Status.PodIP != newPod.Status.PodIP || newPod.Status.PodIP != "" {
					return true
				}
				if oldPod.Status.Phase != newPod.Status.Phase {
					return true
				}
				if newPod.Status.PodIP == "" && newPod.Status.Phase == corev1.PodRunning {
					return true
				}
				if !reflect.DeepEqual(oldPod.Labels, newPod.Labels) {
					return true
				}
				if len(oldPod.Status.ContainerStatuses) != len(newPod.Status.ContainerStatuses) {
					return true
				}

				oldContainerIDs := make(map[string]string)
				newContainerIDs := make(map[string]string)
				for _, cs := range oldPod.Status.ContainerStatuses {
					oldContainerIDs[cs.Name] = cs.ContainerID
				}
				for _, cs := range newPod.Status.ContainerStatuses {
					newContainerIDs[cs.Name] = cs.ContainerID
				}
				return !reflect.DeepEqual(oldContainerIDs, newContainerIDs)
			},
		}).
		Complete(r)
}
