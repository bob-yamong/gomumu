package policy

import (
    "log"
    "github.com/bob-yamong/gomumu/yamong/common"
    "github.com/bob-yamong/gomumu/yamong/pkg/container"
)

type PolicyFeeder struct {
    containerLister *container.PodDetailLister
    policyLister    *PolicyLister
    matchStore      *common.MatchStore
}

func NewPolicyFeeder(containerLister *container.PodDetailLister, policyLister *PolicyLister) *PolicyFeeder {
    feeder := &PolicyFeeder{
        containerLister: containerLister,
        policyLister:    policyLister,
        matchStore:      common.GetGlobalMatchStore(),
    }

    // 매칭 정보가 변경될 때마다 BPF 맵 업데이트
    feeder.matchStore.SetMatchChangedCallback(feeder.updateBPFMap)
    return feeder
}

func (f *PolicyFeeder) updateBPFMap(match *common.ContainerPolicyMatch) {
    // 컨테이너 정보 조회
    container := f.containerLister.GetPodDetail(match.ContainerKey)
    if container == nil {
        log.Printf("Container not found for key: %s", match.ContainerKey)
        return
    }

    // 정책 정보들 조회
    var policies []*common.Policy
    for _, policyKey := range match.PolicyKeys {
        if policy := f.policyLister.GetPolicy(policyKey); policy != nil {
            policies = append(policies, policy)
        }
    }

    // 정책 목록이 비어있다면 BPF 맵에서 제거
    if len(match.PolicyKeys) == 0 {
        log.Printf("Removing BPF maps for container %s", match.ContainerKey)
        // TODO: BPF 맵에서 컨테이너 관련 엔트리 제거
        return
    }

    // BPF 맵 업데이트 로직
    // TODO: 실제 BPF 맵 업데이트 구현
    // 1. LSM 정책 업데이트
    // 2. Tracepoint 정책 업데이트
    log.Printf("Updating BPF maps for container %s with %d policies", 
        match.ContainerKey, len(policies))
}