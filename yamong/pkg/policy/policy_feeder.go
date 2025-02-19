package policy

import (
    "log"
    "github.com/bob-yamong/gomumu/yamong/common"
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
    // containerd ID 파싱
    containerID := parseContainerdID(match.ContainerKey)
    if containerID == "" {
        log.Printf("Invalid container ID format: %s", match.ContainerKey)
        
        // 현재 매칭 정보 출력
        log.Printf("Current match store state:")
        allMatches := f.matchStore.GetAllMatches()
        if len(allMatches) == 0 {
            log.Printf("  Match store is empty")
        } else {
            for containerKey, match := range allMatches {
                log.Printf("  - Container Key: %s", containerKey)
                log.Printf("    Policy Keys: %v", match.PolicyKeys)
                log.Printf("    Last Updated: %v", match.LastUpdated)
            }
        }
        return
    }

    // 정책 정보들 조회
    var policies []*common.Policy
    for _, policyKey := range match.PolicyKeys {
        if policy := GetPolicy(policyKey); policy != nil {
            policies = append(policies, policy)
        } else {
            log.Printf("Failed to get policy by name %s: policy not found", policyKey)
        }
    }

    // 정책 목록이 비어있다면 BPF 맵에서 제거
    if len(match.PolicyKeys) == 0 {
        log.Printf("Removing BPF maps for container %s", containerID)
        // TODO: BPF 맵 업데이트 구현 예정
        return
    }
    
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