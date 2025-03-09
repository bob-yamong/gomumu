package common

import (
	"log"
	"reflect"
	"sync"
	"time"

	"github.com/bob-yamong/gomumu/yamong/pkg/util"
)

// 컨테이너와 정책 간의 매칭 정보
type TargetPolicyMatch struct {
	TargetKey     string
	PolicyKeys    []string
	LastUpdated   time.Time
	PidNsID       uint32
	MntNsID       uint32
	PodName       string
	ContainerName string
	PodIP         string
	PodNamespace  string
	PodLabels     map[string]string
}

// 전역으로 사용할 매칭 정보 저장소
type MatchStore struct {
	matches map[string]*TargetPolicyMatch // key: targetKey
	mutex   sync.RWMutex

	// 매칭 정보가 변경될 때 호출될 콜백
	onMatchChanged func(match *TargetPolicyMatch)
}

// 싱글톤으로 사용할 전역 변수
var (
	globalMatchStore *MatchStore
	storeOnce        sync.Once
)

// MatchStore 초기화 및 가져오기
func GetGlobalMatchStore() *MatchStore {
	storeOnce.Do(func() {
		globalMatchStore = &MatchStore{
			matches: make(map[string]*TargetPolicyMatch),
		}
	})
	return globalMatchStore
}

// 매칭 정보 업데이트
func (s *MatchStore) UpdateMatch(targetKey string, match *TargetPolicyMatch) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	// Add debug logging
	log.Printf("Updating match for target '%s':", targetKey)
	log.Printf("  - PID NS: %d, MNT NS: %d", match.PidNsID, match.MntNsID)
	log.Printf("  - Pod: %s, Container: %s", match.PodName, match.ContainerName)

	existingMatch, exists := s.matches[targetKey]
	if !exists {
		// 새로운 매칭 추가
		log.Printf("New match created for target '%s' with policies: %v", targetKey, match.PolicyKeys)
		s.matches[targetKey] = match

		// Update reverse map for O(1) lookup
		key := util.PolicyKey{
			PidNsID: match.PidNsID,
			MntNsID: match.MntNsID,
		}
		util.UpdateNamespaceMapping(key, match.PodName, match.ContainerName, match.PodIP, match.PodNamespace, match.PodLabels)

		// Add debug logging for namespace mapping
		log.Printf("Updated namespace mapping - Key: {%d, %d} -> %s/%s, PodIP: %s, Namespace: %s",
			key.PidNsID, key.MntNsID, match.PodName, match.ContainerName, match.PodIP, match.PodNamespace)

		if s.onMatchChanged != nil {
			s.onMatchChanged(match)
		}
		return
	}

	// 정책 목록이나 namespace ID가 변경되었는지 확인
	if !reflect.DeepEqual(existingMatch.PolicyKeys, match.PolicyKeys) ||
		existingMatch.PidNsID != match.PidNsID ||
		existingMatch.MntNsID != match.MntNsID {

		// Remove old reverse mapping if namespace IDs changed
		if existingMatch.PidNsID != match.PidNsID || existingMatch.MntNsID != match.MntNsID {
			oldKey := util.PolicyKey{
				PidNsID: existingMatch.PidNsID,
				MntNsID: existingMatch.MntNsID,
			}
			util.RemoveNamespaceMapping(oldKey)

			// Add new reverse mapping
			newKey := util.PolicyKey{
				PidNsID: match.PidNsID,
				MntNsID: match.MntNsID,
			}
			util.UpdateNamespaceMapping(newKey, match.PodName, match.ContainerName, match.PodIP, match.PodNamespace, match.PodLabels)
		}

		log.Printf("Match updated for target '%s':", targetKey)
		log.Printf("  - Old policies: %v", existingMatch.PolicyKeys)
		log.Printf("  - New policies: %v", match.PolicyKeys)
		log.Printf("  - PodIP: %s", match.PodIP)

		s.matches[targetKey] = match
		if s.onMatchChanged != nil {
			s.onMatchChanged(match)
		}
	}
}

// 매칭 정보 조회
func (s *MatchStore) GetMatch(targetKey string) *TargetPolicyMatch {
	s.mutex.RLock()
	defer s.mutex.RUnlock()
	return s.matches[targetKey]
}

// 변경 콜백 설정
func (s *MatchStore) SetMatchChangedCallback(callback func(match *TargetPolicyMatch)) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.onMatchChanged = callback
}

// 컨테이너 매칭 정보 삭제
func (s *MatchStore) RemoveTarget(targetKey string) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if match, exists := s.matches[targetKey]; exists {
		// Remove from reverse map
		key := util.PolicyKey{
			PidNsID: match.PidNsID,
			MntNsID: match.MntNsID,
		}
		util.RemoveNamespaceMapping(key)

		log.Printf("Removing match for target '%s' (had policies: %v)", targetKey, match.PolicyKeys)
		delete(s.matches, targetKey)
		if s.onMatchChanged != nil {
			match.PolicyKeys = []string{}
			s.onMatchChanged(match)
		}
	}
}

// 정책이 삭제된 경우 해당 정책을 참조하는 모든 매칭에서 제거
func (s *MatchStore) RemovePolicy(policyKey string) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	log.Printf("Removing policy '%s' from all target matches", policyKey)
	for targetKey, match := range s.matches {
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
			log.Printf("  - Removed from target '%s' (policies now: %v)", targetKey, newPolicyKeys)
			match.PolicyKeys = newPolicyKeys
			match.LastUpdated = time.Now()
			if s.onMatchChanged != nil {
				s.onMatchChanged(match)
			}
		}
	}
}

// 모든 매칭 정보 조회
func (s *MatchStore) GetAllMatches() map[string]*TargetPolicyMatch {
	s.mutex.RLock()
	defer s.mutex.RUnlock()

	// 맵 복사본 생성하여 반환
	matches := make(map[string]*TargetPolicyMatch)
	for k, v := range s.matches {
		matches[k] = v
	}
	return matches
}
