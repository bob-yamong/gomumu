# Poject Gomumu
Policy-based eBPF Container Runtime Solution

## Prerequisite
### Install microk8s
```sh
sudo snap install microk8s --classic
sudo usermod -a -G microk8s $USER
mkdir -p ~/.kube
chmod 0700 ~/.kube
# reopen shell
exit

microk8s status --wait-ready
```

### Clone Repository
```sh
git clone https://github.com/bob-yamong/gomumu.git
cd gomumu
```

### Config Environment Variable
```sh
echo "export DOCKER_REGISTRY_SERVER=YOUR_DOCKER_REGISTRY_SERVER" >> ~/.bashrc
echo "export DOCKER_REGISTRY_USERNAME=YOUR_DOCKER_REGISTRY_USERNAME" >> ~/.bashrc
echo "export DOCKER_REGISTRY_PASSWORD=YOUR-DOCKER_REGISTRY_PASSWORD" >> ~/.bashrc
echo "export OPERATOR_NAMESPACE=YOUR_OPERATOR_NAMESPACE" >> ~/.bashrc
```
### Enable lsm
```sh
bash ./scripts/setup/lsm-config.sh
sudo reboot
```
### Install dependencies
```sh
bash ./scripts/setup/install-dependencies.sh
```
### Install golang
```sh
bash ./scripts/setup/install-go.sh
source ~/.bashrc
go version
```
### Install docker
```sh
bash ./scripts/setup/install-docker.sh
sudo usermod -aG docker $USER
#-------
# exit
# -------
echo $DOCKER_REGISTRY_PASSWORD | docker login -u $DOCKER_REGISTRY_USERNAME --password-stdin $DOCKER_REGISTRY_SERVER

```
### Add alias
```sh
sudo snap alias microk8s.kubectl kubectl
```

## How to Run
> [!WARNING]  
> **Depending on EKS and microk8s, yamong.yaml file needs to be modified.**
```yaml
# ./yaml/yamong.yaml
...
- name: containerd-dir
  hostPath:
    path: /var/snap/microk8s/common/run/ # Default microk8s. For EKS, use "/run/containerd" 
    type: Directory
```
### Deploy
```sh
sudo bash ./scripts/deploy.sh
```
### Check Pods
```sh
kubectl get pods -A
```
## Test Policy
### Apply Policy
```sh
kubectl apply -f policy-test.yaml
kubectl apply -f test-pod.yaml
```
### Test Enforcement & Logging
```sh
kubectl get pods
kubectl exec -it podtest-passwd -- /bin/bash
```
### Example Policy File
```yaml
apiVersion: watch.yamong.com/v1alpha1
kind: Policy
metadata:
  name: passwd-restrict-policy
spec:
  apiVersion: "v1alpha1"
  name: "passwd-restrict-policy"
  classification: "pod"
  targetName: "podtest*"
  priority: 1
  policies:
    - lsmPolicies:
        file:
          - path: "/etc/passwd"
            flags: ["read", "write", "append"]
            uid: []
        network: []
        process: []
      tracepointPolicy:
        syscalls: ["openat"]
      networkPolicy: []
```
## Debug guide
### How to Build bpf.c

1. Create a `build` directory inside `yamong/pkg/eBPF`
2. Build the .o files from the bpf.c code using make in `yamong/bpf`

```sh
eBPF
├── build
│   ├── enforcement.bpf.o
│   └── tracepoint.bpf.o
├── enforcement.go
├── generate.go
└── tracepoint.go
```

### BPF Debuging

1. Check if the BPF program is loaded:

```sh
sudo bpftool prog show
```

2. Check if the BPF program is attached:

```sh
sudo bpftool prog list
```

3. Check if the BPF program is running:

```sh
sudo bpftool prog tracelog -p <prog_id>
```

4. Check map entries:

```sh
sudo bpftool map show
```

```sh
sudo bpftool map dump id <map_id>
```

```sh
sudo bpftool map dump id <map_id> key <key>
```
