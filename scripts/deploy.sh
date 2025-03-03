#!/bin/bash
# Exit on any error
set -e

OPERATOR_IMG="registry.yamong.dev/gomumu-operator:dev"
APP_IMG="registry.yamong.dev/gomumu:dev"

handle_error() {
    echo "Error: $1"
    exit 1
}

echo "=== Cleaning up existing resources ==="
# 기존 pod 삭제
kubectl delete daemonset yamong || true
# 기존 이미지 삭제
docker rmi ${APP_IMG} || true
# 기존 오퍼레이터 삭제

kubectl create secret docker-registry regcred \
    --docker-server=$DOCKER_REGISTRY_SERVER \
    --docker-username=$DOCKER_REGISTRY_USERNAME \
    --docker-password=$DOCKER_REGISTRY_PASSWORD \

if kubectl get namespace "$OPERATOR_NAMESPACE" > /dev/null 2>&1; then
    echo "Namespace '$OPERATOR_NAMESPACE' already exists"
else
    echo "Creating Namespace '$OPERATOR_NAMESPACE'"
    kubectl create namespace operator-system
fi

kubectl create secret docker-registry regcred \
    --docker-server=$DOCKER_REGISTRY_SERVER \
    --docker-username=$DOCKER_REGISTRY_USERNAME \
    --docker-password=$DOCKER_REGISTRY_PASSWORD \
    --namespace=$OPERATOR_NAMESPACE 

kubectl apply -f ./yaml/yamong-sa.yaml

echo "=== Starting build and deployment process ==="
make clean

echo "Building and deploying operator..."
cd operator || handle_error "Failed to change directory to operator"

if ! make manifests; then
    handle_error "Failed to generate manifests"
fi

if ! make install; then
    handle_error "Failed to install operator"
fi

if ! make deploy IMG="${OPERATOR_IMG}"; then
    handle_error "Failed to deploy operator"
fi

echo "Building and deploying main application..."
cd ..
make deploy IMG="${APP_IMG}"