package kafka

import (
	"encoding/json"
	"log"
	// github.com/segmentio/kafka-go 등 원하는 라이브러리
)

type KafkaProducer struct {
    // 예: segmentio/kafka-go
    // writer *kafka.Writer
}

// NewKafkaProducer: 브로커, 토픽 등 설정
func NewKafkaProducer(brokers []string, topic string) (*KafkaProducer, error) {
    // writer := &kafka.Writer{
    //    Addr:     kafka.TCP(brokers...),
    //    Topic:    topic,
    //    Balancer: &kafka.LeastBytes{},
    // }
    // return &KafkaProducer{writer: writer}, nil

    return &KafkaProducer{}, nil
}

// SendEvents: 배치 전송
func (kp *KafkaProducer) SendEvents(events interface{}) error {
    // 1. 직렬화(JSON 등)
    data, err := json.Marshal(events)
    if err != nil {
        return err
    }

    // 2. kafka로 전송 (아래는 예시)
    // err = kp.writer.WriteMessages(context.Background(), kafka.Message{
    //     Value: data,
    // })
    // if err != nil {
    //     return err
    // }

    log.Printf("[KafkaProducer] send batch size: %d", len(data))
    return nil
}

func (kp *KafkaProducer) Close() error {
    // kp.writer.Close()
    return nil
}
