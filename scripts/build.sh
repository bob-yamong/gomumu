#!/bin/bash
# Exit on any error
set -e

OPERATOR_IMG="anseunghyeon/crd-pod-watcher:latest"
APP_IMG="anseunghyeon/yamong-test-1:v1.0.3"

handle_error() {
    echo "Error: $1"
    exit 1
}

echo "=== Cleaning up existing resources ==="
# 기존 pod 삭제
kubectl delete pod yamong || true
# 기존 이미지 삭제
docker rmi ${APP_IMG} || true
# 기존 오퍼레이터 삭제

kubectl apply -f ./yaml_script/yamong-sa.yaml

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
make build
make docker-build IMG="${APP_IMG}"
docker push "${APP_IMG}"
make deploy IMG="${APP_IMG}"