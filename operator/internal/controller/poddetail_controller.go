/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/
package controller

import (
    "context"
    "time"

    corev1 "k8s.io/api/core/v1"
    "k8s.io/apimachinery/pkg/api/errors"
    "k8s.io/apimachinery/pkg/runtime"
    "k8s.io/apimachinery/pkg/types"
    ctrl "sigs.k8s.io/controller-runtime"
    "sigs.k8s.io/controller-runtime/pkg/client"
    "sigs.k8s.io/controller-runtime/pkg/log"

    watchv1alpha1 "github.com/bob-yamong/gomumu/api/v1alpha1"
    metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// PodDetailReconciler reconciles a PodDetail object
type PodDetailReconciler struct {
    client.Client
    Scheme *runtime.Scheme
}

// Reconcile is triggered whenever the watched resource changes
func (r *PodDetailReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
    logger := log.FromContext(ctx)
    
    var pod corev1.Pod
    err := r.Get(ctx, req.NamespacedName, &pod)
    if err != nil {
        if errors.IsNotFound(err) {
            crName := req.Namespace + "--" + req.Name
            var existingCR watchv1alpha1.PodDetail
            crKey := types.NamespacedName{
                Name:      crName,
                Namespace: "default",
            }
            if delErr := r.Get(ctx, crKey, &existingCR); delErr == nil {
                if finalErr := r.Delete(ctx, &existingCR); finalErr != nil {
                    logger.Error(finalErr, "Failed to delete PodDetail CR when Pod was deleted", "CR", crName)
                } else {
                    logger.Info("Deleted PodDetail CR because the Pod was deleted", "CR", crName)
                }
            }
            return ctrl.Result{}, nil
        }
        return ctrl.Result{}, err
    }
    if pod.Spec.NodeName == "" {
        return ctrl.Result{}, nil
    }

    containers := make([]watchv1alpha1.ContainerInfo, 0, len(pod.Status.ContainerStatuses))
    for _, cs := range pod.Status.ContainerStatuses {
        containers = append(containers, watchv1alpha1.ContainerInfo{
            ContainerName: cs.Name,
            ContainerID:   cs.ContainerID,
        })
    }

    //PodDetail CR name => "<namespace>--<podName>" (pod 네임은 같은 네임스페이스에서 안겹침 cr은 클러스터 단위니까 상관 없음)
    crName := req.Namespace + "--" + req.Name

    var podDetail watchv1alpha1.PodDetail
    err = r.Get(ctx, types.NamespacedName{
        Name:      crName,
        Namespace: "default", // CR이 생성되는  네임스페이스이거 yamong으로 바꿔야할듯듯
}, &podDetail)

    if err != nil && errors.IsNotFound(err) {
        // Create new PodDetail
        podDetail = watchv1alpha1.PodDetail{
            ObjectMeta: metav1.ObjectMeta{
                Name:      crName,
                Namespace: "default",
            },
            Spec: watchv1alpha1.PodDetailSpec{
                NodeName:   pod.Spec.NodeName,
                PodName:    pod.Name,
                Containers: containers,
            },
            Status: watchv1alpha1.PodDetailStatus{
                LastUpdateTime: &metav1.Time{Time: time.Now()},
            },
        }
        if createErr := r.Create(ctx, &podDetail); createErr != nil {
            logger.Error(createErr, "Failed to create PodDetail CR")
            return ctrl.Result{}, createErr
        }
        logger.Info("Created new PodDetail CR", "name", crName)
    } else if err != nil {
        return ctrl.Result{}, err
    } else {
        // Update existing
        updated := false
        if podDetail.Spec.NodeName != pod.Spec.NodeName {
            podDetail.Spec.NodeName = pod.Spec.NodeName
            updated = true
        }
        // Update containers if changed
        if len(podDetail.Spec.Containers) != len(containers) {
            podDetail.Spec.Containers = containers
            updated = true
        }
        if updated {
            podDetail.Status.LastUpdateTime = &metav1.Time{Time: time.Now()}
            if updateErr := r.Update(ctx, &podDetail); updateErr != nil {
                logger.Error(updateErr, "Failed to update PodDetail CR")
                return ctrl.Result{}, updateErr
            }
            logger.Info("Updated PodDetail CR", "name", crName)
        }
    }

    return ctrl.Result{}, nil
}

// SetupWithManager changes the watch target from PodDetail -> Pod
func (r *PodDetailReconciler) SetupWithManager(mgr ctrl.Manager) error {
    // Instead of For(&watchv1alpha1.PodDetail{}),
    // we watch Pod resource
    return ctrl.NewControllerManagedBy(mgr).
        For(&corev1.Pod{}). // watch Pod
        Complete(r)
}

