apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: yamong
  namespace: default
spec:
  selector:
    matchLabels:
      name: yamong
  template:
    metadata:
      labels:
        name: yamong
    spec:
      serviceAccountName: yamong-sa
      hostPID: true
      hostNetwork: true
      dnsPolicy: ClusterFirstWithHostNet
      imagePullSecrets:
      - name: regcred
      containers:
      - name: yamong
        image: registry.yamong.dev/gomumu:dev
        imagePullPolicy: Always
        securityContext:
          privileged: true
          capabilities:
            add:
            - SYS_ADMIN
            - SYS_RESOURCE
            - SYS_PTRACE
        env:
        - name: NODE_NAME
          valueFrom:
            fieldRef:
              fieldPath: spec.nodeName
        - name: KAFKA_BROKERS
          value: "113.198.229.153:3002"
        volumeMounts:
        - name: bpf-fs
          mountPath: /sys/fs/bpf
        - name: debugfs
          mountPath: /sys/kernel/debug
        - name: host-fs
          mountPath: /host
          readOnly: true
        - name: modules-dir
          mountPath: /lib/modules
          readOnly: true
        - name: containerd-dir
          mountPath: /containerd
      volumes:
      - name: bpf-fs
        hostPath:
          path: /sys/fs/bpf
          type: Directory
      - name: debugfs
        hostPath:
          path: /sys/kernel/debug
          type: Directory
      - name: host-fs
        hostPath:
          path: /
      - name: modules-dir
        hostPath:
          path: /lib/modules
      - name: containerd-dir
        hostPath:
          path: /run/containerd # EKS, mk8s 
          type: Directory