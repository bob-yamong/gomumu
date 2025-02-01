package policy

import (
    "log"
    "github.com/bob-yamong/gomumu/yamong/common"
    "github.com/bob-yamong/gomumu/yamong/pkg/container"
    "github.com/bob-yamong/gomumu/yamong/pkg/eBPF"
)

type PolicyFeeder struct {
    matchStore  *common.MatchStore
    bpfManager  *eBPF.TracepointManager
}

func NewPolicyFeeder(mgr *eBPF.TracepointManager) *PolicyFeeder {
    feeder := &PolicyFeeder{
        matchStore: common.GetGlobalMatchStore(),
        bpfManager: mgr,
    }

    // 매칭 정보가 변경될 때마다 BPF 맵 업데이트
    feeder.matchStore.SetMatchChangedCallback(feeder.updateBPFMap)
    return feeder
}

func (f *PolicyFeeder) updateBPFMap(match *common.ContainerPolicyMatch) {
    // 컨테이너 정보 조회 (전역 함수 사용)
    container := container.GetPodDetail(match.ContainerKey)
    if container == nil {
        log.Printf("Container not found for key: %s", match.ContainerKey)
        return
    }

    // 정책 정보들 조회 (전역 함수 사용)
    var policies []*common.Policy
    for _, policyKey := range match.PolicyKeys {
        if policy := GetPolicy(policyKey); policy != nil {
            policies = append(policies, policy)
        }
    }

    // 정책 목록이 비어있다면 BPF 맵에서 제거
    if len(match.PolicyKeys) == 0 {
        log.Printf("Removing BPF maps for container %s", match.ContainerKey)
        // TODO: BPF 맵 업데이트 구현 예정
        // 1. LSM 맵에서 컨테이너 제거
        // 2. Tracepoint 맵에서 컨테이너 제거
        return
    }

    log.Printf("Container info - PID NS: %s, Mount NS: %s, Cgroup ID: %s", 
        container.PIDNamespace, 
        container.MountNamespace, 
        container.CgroupID)
    
    log.Printf("Would update BPF maps for container %s with %d policies:", 
        match.ContainerKey, len(policies))
    
    // TODO: BPF 맵 업데이트 구현 예정
    // 1. LSM 맵 업데이트
    //    - 컨테이너 namespace IDs로 키 생성
    //    - 허용된 syscall 번호들을 값으로 설정
    
    // 2. Tracepoint 맵 업데이트
    //    - 컨테이너 cgroup ID로 키 생성
    //    - 모니터링할 syscall 번호들을 값으로 설정
    
    // 각 정책 로깅
    for _, pol := range policies {
        log.Printf("  - Policy: %s", pol.Name)
        // TODO: 정책별 상세 내용 처리
        //  - LSM 허용 목록 추출
        //  - Tracepoint 모니터링 목록 추출
    }
}