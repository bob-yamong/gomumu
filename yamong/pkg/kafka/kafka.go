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

// KafkaProducer is a wrapper around the Confluent Kafka Producer.
type KafkaProducer struct {
	producer *ckafka.Producer
	wg       sync.WaitGroup
}

// NewKafkaProducer creates a new KafkaProducer instance.
func NewKafkaProducer(brokers string) (*KafkaProducer, error) {
	configMap := &ckafka.ConfigMap{
		"bootstrap.servers": brokers,
		// You can add more configuration options here, e.g. "acks", "message.timeout.ms", etc.
	}

	p, err := ckafka.NewProducer(configMap)
	if err != nil {
		return nil, fmt.Errorf("failed to create producer: %w", err)
	}

	kp := &KafkaProducer{producer: p}

	// Launch a goroutine to handle delivery reports and other producer events.
	kp.wg.Add(1)
	go func() {
		defer kp.wg.Done()
		for e := range p.Events() {
			switch ev := e.(type) {
			case *ckafka.Message:
				if ev.TopicPartition.Error != nil {
					log.Printf("Delivery failed: %v", ev.TopicPartition.Error)
				} else {
					// Successfully delivered
					// log.Printf("Delivered message to %v", ev.TopicPartition)
				}
			default:
				// Handle other event types if necessary.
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

// SendBatchTP sends a batch of TP events to the given Kafka topic.
func (kp *KafkaProducer) SendBatchTP(events []model.TPEvent, topic string) error {
	for _, e := range events {
		data, err := json.Marshal(e)
		if err != nil {
			log.Printf("JSON marshal error: %v", err)
			continue
		}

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

// ExtendedLSMEvent enriches the original LSMEvent with node and container metadata.
type ExtendedLSMEvent struct {
	model.LSMEvent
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
		// Lookup the container name based on the pid and mnt namespace IDs.
		containerName, err := util.GetContainerName(e.PidID, e.MntID)
		if err != nil {
			log.Printf("Could not get container name for event %+v: %v", e, err)
			containerName = "unknown"
		}

		// Build the extended event.
		extended := ExtendedLSMEvent{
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
