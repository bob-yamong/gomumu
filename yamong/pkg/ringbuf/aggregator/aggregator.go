package aggregator

import (
	"log"
	"time"

	"github.com/bob-yamong/gomumu/yamong/pkg/kafka"
	"github.com/bob-yamong/gomumu/yamong/pkg/ringbuf/model"
)

// StartAggregator: 파싱된 ringbuf 이벤트(원본: []byte)를 여러 고루틴(worker)에서 처리
func StartAggregator(events <-chan []byte, concurrency int) {
    const batchSize = 10000
    const flushInterval = 3 * time.Second

    for i := 0; i < concurrency; i++ {
        go aggregatorWorker(i, events, batchSize, flushInterval)
    }
}

func StartLSMAggregator(lsmEvents <-chan []byte, concurrency int) {
    const batchSize = 10000
    const flushInterval = 3 * time.Second

    for i := 0; i < concurrency; i++ {
        go lsmAggregatorWorker(i, lsmEvents, batchSize, flushInterval)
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

    batch := make([]model.EventT, 0, batchSize)

    for {
        select {
        case data, ok := <-events:
            if !ok {
                // 채널 닫혔으면 남은 batch flush 후 종료
                flushBatch(workerID, batch)
                return
            }
            evt, err := model.ParseEvent(data)
            if err != nil {
                log.Printf("[Worker %d] parse error: %v", workerID, err)
                continue
            }
            batch = append(batch, evt)

            if len(batch) >= batchSize {
                flushBatch(workerID, batch)
                batch = make([]model.EventT, 0, batchSize)
            }

        case <-ticker.C:
            // 주기적으로 flush
            if len(batch) > 0 {
                flushBatch(workerID, batch)
                batch = make([]model.EventT, 0, batchSize)
            }
        }
    }
}

func lsmAggregatorWorker(
    workerID int,
    events <-chan []byte,
    batchSize int,
    interval time.Duration,
) {
    ticker := time.NewTicker(interval)
    defer ticker.Stop()

    var batch []model.LSMEvent
    batch = make([]model.LSMEvent, 0, batchSize)

    for {
        select {
        case data, ok := <-events:
            if !ok {
                flushLSMBatch(workerID, batch)
                return
            }

            evt, err := model.ParseLSMEvent(data)
            if err != nil {
                log.Printf("[LSM Worker %d] parse error: %v", workerID, err)
                continue
            }

            batch = append(batch, evt)
            if len(batch) >= batchSize {
                flushLSMBatch(workerID, batch)
                batch = make([]model.LSMEvent, 0, batchSize)
            }

        case <-ticker.C:
            if len(batch) > 0 {
                flushLSMBatch(workerID, batch)
                batch = make([]model.LSMEvent, 0, batchSize)
            }
        }
    }
}

var kafkaProducer *kafka.KafkaProducer

func InitKafkaProducer(brokers string) error {
    p, err := kafka.NewKafkaProducer(brokers)
    if err != nil {
        return err
    }
    kafkaProducer = p
    return nil
}

func CloseKafkaProducer() {
    if kafkaProducer != nil {
        kafkaProducer.Close()
    }
}

// flushBatch에서 Kafka로 전송
func flushBatch(workerID int, batch []model.EventT) {
    if len(batch) == 0 {
        return
    }

    // Kafka 전송
    if kafkaProducer != nil {
        err := kafkaProducer.SendBatch(batch, "your_topic_here")
        if err != nil {
            log.Printf("[Worker %d] Kafka send error: %v", workerID, err)
        }
    }

    log.Printf("[Worker %d] flush batch: %d events", workerID, len(batch))
}

func flushLSMBatch(workerID int, batch []model.LSMEvent) {
    if len(batch) == 0 {
        return
    }
    // Kafka로 전송
    if kafkaProducer != nil {
        err := kafkaProducer.SendBatchLSM(batch, "lsm_topic")
        if err != nil {
            log.Printf("[LSM Worker %d] Kafka send error: %v", workerID, err)
        }
    }

    log.Printf("[LSM Worker %d] flush batch: %d LSM events", workerID, len(batch))
}
