# Poject Gomumu

## Prequisite

```sh
bash ./scripts/setup/lsm-config.sh
sudo reboot
bash ./scripts/setup/install-dependencies.sh
bash ./scripts/setup/install-go.sh
bash ./scripts/setup/install-docker.sh
sudo usermod -aG docker <user_id>
```

## How to Run

```sh
sudo bash ./scripts/deploy.sh
```

## How to Build bpf.c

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

## BPF Debug Guide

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
