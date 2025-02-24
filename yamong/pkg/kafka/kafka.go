package kafka

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync"

	ckafka "github.com/confluentinc/confluent-kafka-go/kafka"

	// ringbuf.Event 구조체
	"github.com/bob-yamong/gomumu/yamong/pkg/ringbuf/model"
)

// Kafka 토픽, 파티션, acks, 재시도, 인증, 암호화 등 설정 필요
// KafkaProducer는 Confluent Kafka Producer 래퍼 구조체
type KafkaProducer struct {
    producer *ckafka.Producer
    wg       sync.WaitGroup
}

// NewKafkaProducer: Producer 인스턴스 생성
func NewKafkaProducer(brokers string) (*KafkaProducer, error) {
    configMap := &ckafka.ConfigMap{
        "bootstrap.servers": brokers,

        // 적절히 옵션 추가
        // 예: "acks": "all"
        //     "delivery.report.only.error": true
        //     "message.timeout.ms": 30000
    }

    p, err := ckafka.NewProducer(configMap)
    if err != nil {
        return nil, fmt.Errorf("failed to create producer: %w", err)
    }

    kp := &KafkaProducer{producer: p}

    // delivery report를 받기 위한 핸들러
    kp.wg.Add(1)
    go func() {
        defer kp.wg.Done()
        for e := range p.Events() {
            switch ev := e.(type) {
            case *ckafka.Message:
                if ev.TopicPartition.Error != nil {
                    log.Printf("Delivery failed: %v", ev.TopicPartition.Error)
                } else {
                    // 성공적으로 전송됨
                    // log.Printf("Delivered message to %v", ev.TopicPartition)
                }
            default:
                // 기타 이벤트 로그 (stats, etc)
            }
        }
    }()

    return kp, nil
}

// Close: 프로듀서 종료 (전송 대기 중인 메시지 Flush 포함)
func (kp *KafkaProducer) Close() {
    // producer.Events() 채널 닫힘
    kp.producer.Close()
    // goroutine 종료 대기
    kp.wg.Wait()
}

// SendBatch: 이벤트들을 JSON 변환 후, topic에 Produce
func (kp *KafkaProducer) SendBatchTP(events []model.TPEvent, topic string) error {
    for _, e := range events {
        // JSON 직렬화
        data, err := json.Marshal(e)
        if err != nil {
            log.Printf("JSON marshal error: %v", err)
            continue
        }

        // 비동기 Produce
        err = kp.producer.Produce(&ckafka.Message{
            TopicPartition: ckafka.TopicPartition{Topic: &topic, Partition: ckafka.PartitionAny},
            Value:          data,
        }, nil)
        if err != nil {
            // 큐가 꽉 찼거나 기타 오류
            log.Printf("Produce error: %v", err)
        }
    }

    // 비동기로 전송되므로, 여기서 바로 err 체크는 어렵고
    // 위 delivery handler에서 확인. 필요시 Flush() 호출 가능.
    // ex) kp.producer.Flush(5000) // 5초 이내 전송 시도 후 반환

    return nil
}

func (kp *KafkaProducer) SendBatchLSM(lsmEvents []model.LSMEvent, topic string) error {
    nodeName := os.Getenv("NODE_NAME")
    if nodeName == "" {
        log.Println("NODE_NAME environment variable is not set")
    }

    for _, e := range lsmEvents {
        // Look up the container name using the pid and mnt namespace IDs.
        containerName, err := util.getContainerName(e.PidID, e.MntID)
        if err != nil {
            log.Printf("Could not get container name for event %+v: %v", e, err)
            // You might decide to continue or set containerName to a default value.
            containerName = "unknown"
        }

        // Build the extended event.
        extended := model.ExtendedLSMEvent{
            LSMEvent:      e,
            NodeName:      nodeName,
            ContainerName: containerName,
        }

        data, err := json.Marshal(extended)
        if err != nil {
            log.Printf("JSON marshal error: %v", err)
            continue
        }

        // Produce the enriched event to Kafka.
        err = kp.producer.Produce(&ckafka.Message{
            TopicPartition: ckafka.TopicPartition{Topic: &topic, Partition: ckafka.PartitionAny},
            Value:          data,
        }, nil)
        if err != nil {
            log.Printf("Produce error: %v", err)
        }
    }
    return nil
}
