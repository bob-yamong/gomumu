package ringbuf

import (
	"log"
	"time"
)

// StartAggregator: 파싱된 ringbuf 이벤트(원본: []byte)를 여러 고루틴(worker)에서 처리
func StartAggregator(events <-chan []byte, concurrency int) {
    const batchSize = 10000
    const flushInterval = 3 * time.Second

    for i := 0; i < concurrency; i++ {
        go aggregatorWorker(i, events, batchSize, flushInterval)
    }
}

// aggregatorWorker: ringbuf에서 받은 []byte → parseEvent → batch 처리
func aggregatorWorker(
    workerID int,
    events <-chan []byte,
    batchSize int,
    interval time.Duration,
) {
    ticker := time.NewTicker(interval)
    defer ticker.Stop()

    batch := make([]EventT, 0, batchSize)

    for {
        select {
        case data, ok := <-events:
            if !ok {
                // 채널 닫혔으면 남은 batch flush 후 종료
                flushBatch(workerID, batch)
                return
            }
            evt, err := parseEvent(data)
            if err != nil {
                log.Printf("[Worker %d] parse error: %v", workerID, err)
                continue
            }
            batch = append(batch, evt)

            if len(batch) >= batchSize {
                flushBatch(workerID, batch)
                batch = make([]EventT, 0, batchSize)
            }

        case <-ticker.C:
            // 주기적으로 flush
            if len(batch) > 0 {
                flushBatch(workerID, batch)
                batch = make([]EventT, 0, batchSize)
            }
        }
    }
}

// flushBatch: 모인 이벤트를 한 번에 처리
func flushBatch(workerID int, batch []EventT) {
    if len(batch) == 0 {
        return
    }
    // 여기서 Kafka/DB 저장 등
    log.Printf("[Worker %d] flush batch: %d events", workerID, len(batch))

    // 예시로 첫 이벤트 일부 출력
    first := batch[0]
    log.Printf("[Worker %d] first pid=%d comm=%s", workerID,
        first.Task.Pid,
        first.Task.Comm, // 실제 문자열 변환은 bytes.TrimRight(...)
    )
}
