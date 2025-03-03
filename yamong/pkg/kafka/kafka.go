package kafka

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync"

	ckafka "github.com/confluentinc/confluent-kafka-go/kafka"

	"github.com/bob-yamong/gomumu/yamong/pkg/ringbuf/model"
	"github.com/bob-yamong/gomumu/yamong/pkg/util"
)

// KafkaProducer는 Confluent Kafka Producer 래퍼 구조체
type KafkaProducer struct {
	producer *ckafka.Producer
	wg       sync.WaitGroup
}

// NewKafkaProducer creates a new KafkaProducer instance.
func NewKafkaProducer(brokers string) (*KafkaProducer, error) {
	configMap := &ckafka.ConfigMap{
		"bootstrap.servers": brokers,
		// 추가 옵션 설정 가능
	}

	p, err := ckafka.NewProducer(configMap)
	if err != nil {
		return nil, fmt.Errorf("failed to create producer: %w", err)
	}

	kp := &KafkaProducer{
		producer: p,
	}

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

// Close flushes pending messages and closes the producer.
func (kp *KafkaProducer) Close() {
	kp.producer.Close()
	kp.wg.Wait()
}

// ExtendedLSMEvent enriches the original LSMEvent with node and container metadata.
type ExtendedLSMEvent struct {
	model.LSMEventStr
	NodeName      string `json:"nodeName"`
	ContainerName string `json:"containerName"`
}

// SendBatchLSM sends a batch of enriched LSM events to the given Kafka topic.
// It obtains the node name from an environment variable and retrieves the container name
// by matching the pid and mount namespace IDs via the util.GetContainerName helper.
func (kp *KafkaProducer) SendBatchLSM(lsmEvents []model.LSMEvent, topic string) error {
	// Get the node name from the environment (set via the Downward API).
	nodeName := os.Getenv("NODE_NAME")
	if nodeName == "" {
		log.Println("NODE_NAME environment variable is not set")
		nodeName = "unknown"
	} else {
		log.Printf("Node name: %s", nodeName)
	}

	// Process each LSM event.
	for _, e := range lsmEvents {
		// Lookup the container name using the provided namespace IDs.
		containerName, err := util.GetContainerName(e.PidID, e.MntID)
		if err != nil {
			log.Printf("Could not get container name for LSM event %+v: %v", e, err)
			containerName = "unknown"
		}

		// Build the extended event.

		stringifiedEvent := e.ToStringified()
		extended := ExtendedLSMEvent{
			LSMEventStr:   		stringifiedEvent,
			NodeName:      		nodeName,
			ContainerName: 		containerName,
		}

		data, err := json.Marshal(extended)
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

// ExtendedTPEvent enriches the original TPEvent with node and container metadata.
type ExtendedTPEvent struct {
	model.TPEventStr
	NodeName      string `json:"nodeName"`
	ContainerName string `json:"containerName"`
}

// SendBatchTP sends a batch of enriched TP events to the given Kafka topic.
// It obtains the node name from an environment variable and retrieves the container name
// by matching the namespace IDs from the TPEvent's Task via the util.GetContainerName helper.
func (kp *KafkaProducer) SendBatchTP(events []model.TPEvent, topic string) error {
	// Get the node name from the environment.
	nodeName := os.Getenv("NODE_NAME")
	if nodeName == "" {
		log.Println("NODE_NAME environment variable is not set")
		nodeName = "unknown"
	} else {
		log.Printf("Node name: %s", nodeName)
	}

	// Process each TP event.
	for _, e := range events {
		// Use the PID and MNT namespace IDs from the embedded Task.
		containerName, err := util.GetContainerName(e.Task.PidNamespace, e.Task.MntNamespace)
		if err != nil {
			log.Printf("Could not get container name for TP event %+v: %v", e, err)
			containerName = "unknown"
		}

		// Build the extended TP event.
		stringifiedEvent := e.ToStringified()
		extended := ExtendedTPEvent{
			TPEventStr:    		stringifiedEvent,
			NodeName:      		nodeName,
			ContainerName:  	containerName,
		}

		data, err := json.Marshal(extended)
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
