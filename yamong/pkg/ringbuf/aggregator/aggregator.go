package aggregator

import (
	"log"
	"time"

	"github.com/bob-yamong/gomumu/yamong/pkg/kafka"
	"github.com/bob-yamong/gomumu/yamong/pkg/ringbuf/model"
)

// StartAggregator: 파싱된 ringbuf 이벤트(원본: []byte)를 여러 고루틴(worker)에서 처리
func StartTPAggregator(events <-chan []byte, concurrency int) {
    const batchSize = 10000
    const flushInterval = 3 * time.Second

    for i := 0; i < concurrency; i++ {
        go tpAggregatorWorker(i, events, batchSize, flushInterval)
    }
}

func StartLSMAggregator(lsmEvents <-chan []byte, concurrency int) {
    const batchSize = 10000
    const flushInterval = 3 * time.Second

    for i := 0; i < concurrency; i++ {
        go lsmAggregatorWorker(i, lsmEvents, batchSize, flushInterval)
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

func tpAggregatorWorker(
	workerID int,
	events <-chan []byte,
	batchSize int,
	interval time.Duration,
) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	tpBatch := make([]model.TPEvent, 0, batchSize)
	networkBatch := make([]model.NetworkEvent, 0, batchSize)

	for {
		select {
		case data, ok := <-events:
			if !ok {
				// Flush remaining events before exiting.
				flushTPBatch(workerID, tpBatch)
				flushNetworkBatch(workerID, networkBatch)
				return
			}
			// Parse the raw TP event.
			rawEvt, err := model.ParseTPEvent(data) // returns a RawTPEvent
			if err != nil {
				log.Printf("[TP Worker %d] parse error: %v", workerID, err)
				continue
			}

			if rawEvt.IsNetworkEvent != 0 {
				networkEvt := rawEvt.ToNetworkEvent()
				networkBatch = append(networkBatch, networkEvt)
				if len(networkBatch) >= batchSize {
					flushNetworkBatch(workerID, networkBatch)
					networkBatch = make([]model.NetworkEvent, 0, batchSize)
				}
			} else {
				tpEvt := rawEvt.ToTPEvent()
				tpBatch = append(tpBatch, tpEvt)
				if len(tpBatch) >= batchSize {
					flushTPBatch(workerID, tpBatch)
					tpBatch = make([]model.TPEvent, 0, batchSize)
				}
			}

		case <-ticker.C:
			if len(tpBatch) > 0 {
				flushTPBatch(workerID, tpBatch)
				tpBatch = make([]model.TPEvent, 0, batchSize)
			}
			if len(networkBatch) > 0 {
				flushNetworkBatch(workerID, networkBatch)
				networkBatch = make([]model.NetworkEvent, 0, batchSize)
			}
		}
	}
}

// flushTPBatch sends a batch of TP events to the "tp_topic".
func flushTPBatch(workerID int, batch []model.TPEvent) {
	if len(batch) == 0 {
		return
	}
	if kafkaProducer != nil {
		err := kafkaProducer.SendBatchTP(batch, "tp_topic")
		if err != nil {
			log.Printf("[TP Worker %d] Kafka send error: %v", workerID, err)
		}
	}
	log.Printf("[TP Worker %d] flush batch: %d TP events", workerID, len(batch))
}

// flushNetworkBatch sends a batch of Network events to the "network_topic".
func flushNetworkBatch(workerID int, batch []model.NetworkEvent) {
	if len(batch) == 0 {
		return
	}
	if kafkaProducer != nil {
		err := kafkaProducer.SendBatchNetwork(batch, "network_topic")
		if err != nil {
			log.Printf("[TP Worker %d] Kafka send error (network): %v", workerID, err)
		}
	}
	log.Printf("[TP Worker %d] flush batch: %d Network events", workerID, len(batch))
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
