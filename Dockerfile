FROM ubuntu:22.04

# 필요한 런타임 패키지 설치
RUN apt-get update && apt-get install -y \
    libelf1 \
    libbpf0 \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# 바이너리 복사
COPY bin/yamong /app/

# 실행 명령
ENTRYPOINT ["/app/yamong"] 