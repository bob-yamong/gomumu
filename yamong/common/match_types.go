package common

import (
    "sync"
    "time"
    "reflect"
)

// 컨테이너와 정책 간의 매칭 정보
type ContainerPolicyMatch struct {
    ContainerKey string     // namespace/podname/containername 형식
    PolicyKeys   []string   // 매칭된 정책들의 키 목록
    LastUpdated  time.Time
}

// 전역으로 사용할 매칭 정보 저장소
type MatchStore struct {
    matches map[string]*ContainerPolicyMatch  // key: containerKey
    mutex   sync.RWMutex
    
    // 매칭 정보가 변경될 때 호출될 콜백
    onMatchChanged func(match *ContainerPolicyMatch)
}

// 싱글톤으로 사용할 전역 변수
var (
    globalMatchStore *MatchStore
    storeOnce       sync.Once
)

// MatchStore 초기화 및 가져오기
func GetGlobalMatchStore() *MatchStore {
    storeOnce.Do(func() {
        globalMatchStore = &MatchStore{
            matches: make(map[string]*ContainerPolicyMatch),
        }
    })
    return globalMatchStore
}

// 매칭 정보 업데이트
func (s *MatchStore) UpdateMatch(containerKey string, policyKeys []string) {
    s.mutex.Lock()
    defer s.mutex.Unlock()

    match := &ContainerPolicyMatch{
        ContainerKey: containerKey,
        PolicyKeys:   policyKeys,
        LastUpdated:  time.Now(),
    }

    // 기존 매칭이 있는지 확인
    existingMatch, exists := s.matches[containerKey]
    if !exists {
        // 새로운 매칭 추가
        s.matches[containerKey] = match
        if s.onMatchChanged != nil {
            s.onMatchChanged(match)
        }
        return
    }

    // 정책 목록이 변경되었는지 확인
    if !reflect.DeepEqual(existingMatch.PolicyKeys, policyKeys) {
        s.matches[containerKey] = match
        if s.onMatchChanged != nil {
            s.onMatchChanged(match)
        }
    }
}

// 매칭 정보 조회
func (s *MatchStore) GetMatch(containerKey string) *ContainerPolicyMatch {
    s.mutex.RLock()
    defer s.mutex.RUnlock()
    return s.matches[containerKey]
}

// 변경 콜백 설정
func (s *MatchStore) SetMatchChangedCallback(callback func(match *ContainerPolicyMatch)) {
    s.mutex.Lock()
    defer s.mutex.Unlock()
    s.onMatchChanged = callback
}

// 컨테이너 매칭 정보 삭제
func (s *MatchStore) RemoveContainer(containerKey string) {
    s.mutex.Lock()
    defer s.mutex.Unlock()

    if match, exists := s.matches[containerKey]; exists {
        delete(s.matches, containerKey)
        if s.onMatchChanged != nil {
            // 빈 정책 목록으로 콜백 호출하여 BPF 맵에서 제거
            match.PolicyKeys = []string{}
            s.onMatchChanged(match)
        }
    }
}

// 정책이 삭제된 경우 해당 정책을 참조하는 모든 매칭에서 제거
func (s *MatchStore) RemovePolicy(policyKey string) {
    s.mutex.Lock()
    defer s.mutex.Unlock()

    for _, match := range s.matches {
        // 정책 목록에서 삭제된 정책 제거
        newPolicyKeys := make([]string, 0)
        policyRemoved := false
        
        for _, key := range match.PolicyKeys {
            if key != policyKey {
                newPolicyKeys = append(newPolicyKeys, key)
            } else {
                policyRemoved = true
            }
        }

        // 정책이 실제로 제거되었다면 업데이트
        if policyRemoved {
            match.PolicyKeys = newPolicyKeys
            match.LastUpdated = time.Now()
            if s.onMatchChanged != nil {
                s.onMatchChanged(match)
            }
        }
    }
}