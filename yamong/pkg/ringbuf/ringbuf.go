package ringbuf

import (
	"encoding/binary"
	"log"
	"time"
)

// Event: BPF에서 ringbuf로 쓰는 데이터 구조와 맞춰야 함
type Event struct {
    Pid  uint32
    Comm [16]byte
    // ... 필요한 필드 추가
}

// parseEvent: RawData([]byte)를 Event 구조체로 변환
func parseEvent(data []byte) (Event, error) {
    var evt Event
    if len(data) < 20 /*예시: Pid(4) + Comm(16)*/ {
        // 실제 필드 사이즈에 맞춰 검사
        return evt, ErrInvalidData
    }
    evt.Pid = binary.LittleEndian.Uint32(data[0:4])
    copy(evt.Comm[:], data[4:20])
    // 나머지 필드도 필요한 만큼 파싱
    return evt, nil
}

// ErrInvalidData: 파싱 실패 오류
var ErrInvalidData = &ParseError{"invalid ringbuf data size"}

// ParseError 단순 예시
type ParseError struct {
    Msg string
}
func (e *ParseError) Error() string { return e.Msg }

// StartAggregator: raw_tracepoint.go가 제공하는 events 채널을 받아와서
// 여러 고루틴(worker)이 병렬로 이벤트를 배치 처리(1만 건 or 3초) 하는 예시
func StartAggregator(events <-chan []byte, concurrency int) {
    // 워커마다 배치 크기, 타임아웃 등을 지정
    const batchSize = 10000
    const flushInterval = 3 * time.Second

    for i := 0; i < concurrency; i++ {
        go aggregatorWorker(i, events, batchSize, flushInterval)
    }
}

// aggregatorWorker: 실제로 ringbuf 이벤트를 받아 Event로 파싱 → 내부 버퍼에 쌓고 → Flush
func aggregatorWorker(workerID int, events <-chan []byte, batchSize int, interval time.Duration) {
    ticker := time.NewTicker(interval)
    defer ticker.Stop()

    batch := make([]Event, 0, batchSize)

    for {
        select {
        case data, ok := <-events:
            if !ok {
                // 채널이 닫혔으면 남은 batch 마저 flush하고 종료
                flushBatch(workerID, batch)
                return
            }
            evt, err := parseEvent(data)
            if err != nil {
                log.Printf("[Worker %d] parse error: %v", workerID, err)
                // 파싱 실패 시 스킵
                continue
            }
            // (Optional) filter or transform
            batch = append(batch, evt)

            if len(batch) >= batchSize {
                flushBatch(workerID, batch)
                batch = make([]Event, 0, batchSize)
            }

        case <-ticker.C:
            // 3초마다 타이머가 울리면 flush
            if len(batch) > 0 {
                flushBatch(workerID, batch)
                batch = make([]Event, 0, batchSize)
            }
        }
    }
}

// flushBatch: 모인 이벤트를 한 번에 처리 (예: Kafka 전송, 로그 저장 등)
func flushBatch(workerID int, batch []Event) {
    if len(batch) == 0 {
        return
    }
    // 여기서 Kafka나 DB로 배치 전송
    // 예: kafkaProducer.SendEvents(batch)
    log.Printf("[Worker %d] flush batch: %d events", workerID, len(batch))
}
