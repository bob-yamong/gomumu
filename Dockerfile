FROM ubuntu:22.04

# 필요한 런타임 패키지 설치
RUN apt-get update && apt-get install -y \
    libelf1 \
    libbpf0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# 바이너리 복사
COPY bin/yamong /app/

# eBPF 오브젝트 파일을 위한 디렉토리 생성 및 파일 복사
RUN mkdir -p /app/pkg/eBPF/build
COPY yamong/pkg/eBPF/build/tracepoint.bpf.o /app/pkg/eBPF/build/

# policy 디렉토리 생성 및 policy.yaml 복사
RUN mkdir -p /app/policy
COPY yamong/policy/policy.yaml /app/policy/

# 실행 명령
ENTRYPOINT ["/app/yamong"] 