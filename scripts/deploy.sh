#!/bin/bash
# Exit on any error
set -e

OPERATOR_IMG="registry.yamong.dev/gomumu-operator:dev"
APP_IMG="registry.yamong.dev/gomumu:network_device_monitor"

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

# Create registry credentials in default namespace
if [ -z "$DOCKER_REGISTRY_SERVER" ] || [ -z "$DOCKER_REGISTRY_USERNAME" ] || [ -z "$DOCKER_REGISTRY_PASSWORD" ]; then
    echo "Warning: Docker registry credentials not fully provided, skipping regcred creation"
else
    echo "Checking Docker registry credentials in default namespace"
    if kubectl get secret regcred -o name 2>/dev/null; then
        echo "Registry credentials already exist in default namespace"
    else
        echo "Creating Docker registry credentials in default namespace"
        kubectl create secret docker-registry regcred \
            --docker-server="$DOCKER_REGISTRY_SERVER" \
            --docker-username="$DOCKER_REGISTRY_USERNAME" \
            --docker-password="$DOCKER_REGISTRY_PASSWORD" \
            --dry-run=client -o yaml | kubectl apply -f -
    fi
fi

# Set operator namespace with a default if not specified
OPERATOR_NAMESPACE=${OPERATOR_NAMESPACE:-"operator-system"}
echo "Using operator namespace: $OPERATOR_NAMESPACE"

# Create operator namespace if it doesn't exist
if kubectl get namespace "$OPERATOR_NAMESPACE" > /dev/null 2>&1; then
    echo "Namespace '$OPERATOR_NAMESPACE' already exists"
else
    echo "Creating namespace '$OPERATOR_NAMESPACE'"
    kubectl create namespace "$OPERATOR_NAMESPACE"
fi

# Create registry credentials in operator namespace
if [ -z "$DOCKER_REGISTRY_SERVER" ] || [ -z "$DOCKER_REGISTRY_USERNAME" ] || [ -z "$DOCKER_REGISTRY_PASSWORD" ]; then
    echo "Warning: Docker registry credentials not fully provided, skipping regcred creation in $OPERATOR_NAMESPACE"
else
    echo "Checking Docker registry credentials in $OPERATOR_NAMESPACE namespace"
    if kubectl get secret regcred -n "$OPERATOR_NAMESPACE" -o name 2>/dev/null; then
        echo "Registry credentials already exist in $OPERATOR_NAMESPACE namespace"
    else
        echo "Creating Docker registry credentials in $OPERATOR_NAMESPACE namespace"
        kubectl create secret docker-registry regcred \
            --docker-server="$DOCKER_REGISTRY_SERVER" \
            --docker-username="$DOCKER_REGISTRY_USERNAME" \
            --docker-password="$DOCKER_REGISTRY_PASSWORD" \
            --namespace="$OPERATOR_NAMESPACE" \
            --dry-run=client -o yaml | kubectl apply -f -
    fi
fi

kubectl apply -f ./yaml/yamong-sa.yaml

echo "=== Starting build and deployment process ==="
make clean

echo "Building and deploying operator..."
cd operator || handle_error "Failed to change directory to operator"

if kubectl get namespace "${NAMESPACE}" > /dev/null 2>&1; then
    echo "Namespace ${NAMESPACE} exists. Running undeploy..."
    if ! make undeploy; then
        handle_error "Failed to undeploy operator"
    fi
else
    echo "Namespace ${NAMESPACE} does not exist. Skipping undeploy."
fi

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
