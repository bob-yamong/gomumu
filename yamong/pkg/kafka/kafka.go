package kafka

import (
	"encoding/json"
	"fmt"
	"log"
	"sync"

	ckafka "github.com/confluentinc/confluent-kafka-go/kafka"

	// ringbuf.Event 구조체
	"github.com/bob-yamong/gomumu/yamong/pkg/ringbuf/model"
)

// KafkaProducer는 Confluent Kafka Producer 래퍼 구조체
type KafkaProducer struct {
	producer *ckafka.Producer
	wg       sync.WaitGroup
}

// NewKafkaProducer: Producer 인스턴스 생성
func NewKafkaProducer(brokers string) (*KafkaProducer, error) {
	configMap := &ckafka.ConfigMap{
		"bootstrap.servers": brokers,
		// 추가 옵션 설정 가능
	}

	p, err := ckafka.NewProducer(configMap)
	if err != nil {
		return nil, fmt.Errorf("failed to create producer: %w", err)
	}

	kp := &KafkaProducer{producer: p}

	// delivery report 핸들러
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
	kp.producer.Close()
	kp.wg.Wait()
}

// SendBatchTP: 이벤트들을 JSON 변환 후, topic에 Produce
func (kp *KafkaProducer) SendBatchTP(events []model.TPEvent, topic string) error {
	for _, e := range events {
		// Convert byte arrays to strings before marshalling
		stringifiedEvent := e.ToStringified()
		data, err := json.Marshal(stringifiedEvent)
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
			log.Printf("Produce error: %v", err)
		}
	}

	return nil
}

// SendBatchLSM: LSM 이벤트들을 JSON 변환 후, topic에 Produce
func (kp *KafkaProducer) SendBatchLSM(lsmEvents []model.LSMEvent, topic string) error {
	for _, e := range lsmEvents {
		// Convert byte arrays to strings before marshalling
		stringifiedEvent := e.ToStringified()
		data, err := json.Marshal(stringifiedEvent)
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
			log.Printf("Produce error: %v", err)
		}
	}
	return nil
}
