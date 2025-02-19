package policy

// PolicyKey: 컨테이너 식별자
type PolicyKey struct {
    PidNsID uint32
    MntNsID uint32
}