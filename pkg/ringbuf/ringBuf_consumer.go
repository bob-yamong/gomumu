package ringbuf

import (
    "bytes"
    "context"
    "encoding/binary"
    "errors"
    "log"
    "os"
    "sync"

    "github.com/cilium/ebpf/ringbuf"
    "github.com/bob-yamong/gomumu/pkg/event"
)

// ConsumeRingbuf: ringbuf.Reader에서 이벤트를 읽어 EventLogger에 전달
func ConsumeRingbuf(ctx context.Context, wg *sync.WaitGroup, rb *ringbuf.Reader, logger *event.EventLogger) {
    defer wg.Done()

    for {
        select {
        case <-ctx.Done():
            return
        default:
        }

        record, err := rb.Read()
        if err != nil {
            if errors.Is(err, os.ErrClosed) {
                // ring buffer 닫힘
                return
            }
            log.Printf("ringbuf read err: %v", err)
            continue
        }

        rawData := record.RawSample
        var e event.Event // pkg/event/eventlogger.go 등에 Event 구조체가 정의되어 있어야 함

        // 최소 길이 검사
        if len(rawData) < binary.Size(e) {
            log.Printf("ringbuf partial data: got %d, want %d", len(rawData), binary.Size(e))
            continue
        }

        // 이벤트 언마샬
        if err := binary.Read(bytes.NewReader(rawData), binary.LittleEndian, &e); err != nil {
            log.Printf("binary.Read event err: %v", err)
            continue
        }

        // 최종적으로 EventLogger에 기록
        logger.AddEvent(e)
    }
}
