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

	var pod corev1.Pod
	if err := r.Get(ctx, req.NamespacedName, &pod); err != nil {
		if errors.IsNotFound(err) {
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

	containers := make([]watchv1alpha1.ContainerInfo, 0, len(pod.Status.ContainerStatuses))
	for _, cs := range pod.Status.ContainerStatuses {
		containers = append(containers, watchv1alpha1.ContainerInfo{
			ContainerName: cs.Name,
			ContainerID:   cs.ContainerID,
		})
	}

	crName := pod.Namespace + "--" + pod.Name

	var podDetail watchv1alpha1.PodDetail
	err := r.Get(ctx, types.NamespacedName{
		Name:      crName,
		Namespace: "default",
	}, &podDetail)

	if err != nil && errors.IsNotFound(err) {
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
				PodIP:      pod.Status.PodIP,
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
		updated := false

		if podDetail.Spec.NodeName != pod.Spec.NodeName {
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
		if podDetail.Spec.PodIP != pod.Status.PodIP {
			logger.Info("Pod IP comparison",
				"pod", pod.Name,
				"current_ip", podDetail.Spec.PodIP,
				"new_ip", pod.Status.PodIP)
			podDetail.Spec.PodIP = pod.Status.PodIP
			updated = true
		}

		if updated {
			podDetail.Status.LastUpdateTime = &metav1.Time{Time: time.Now()}
			if updateErr := r.Update(ctx, &podDetail); updateErr != nil {
				logger.Error(updateErr, "Failed to update PodDetail CR")
				return ctrl.Result{}, updateErr
			}
			logger.Info("PodDetail CR updated", "CRName", crName)
		}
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
				if !ok1 || !ok2 {
					return true
				}
				if oldPod.Status.PodIP != newPod.Status.PodIP {
					return true
				}
				if oldPod.Status.Phase != newPod.Status.Phase {
					return true
				}
				if newPod.Status.PodIP == "" && newPod.Status.Phase == corev1.PodRunning {
					return true
				}

				return false
			},
		}).
		Complete(r)
}
