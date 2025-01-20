package event

import (
    "compress/gzip"
    "fmt"
    "log"
    "os"
    "path/filepath"
    "sync"
    "time"
    "strings"
)

// Event: eBPF 측과 동일한 구조(바이트 매칭)여야 함
type Event struct {
    Timestamp  uint64
    Cnt        uint64
    Pid        uint32
    Tid        uint32
    Gid        uint32
    Ppid       uint32
    Uid        uint32
    SyscallNr  uint32
    Comm       [16]byte
    Syscall    [16]byte
    Args       [6]uint64
    Filename   [256]byte
    Argv       [10][128]byte
    CgroupId   uint64
    CgroupName [64]byte
    ErrorCnt   uint64
}

// EventLogger: 4개 버퍼를 돌아가며 사용하는 구조
type EventLogger struct {
    bufferSize int
    basePath   string

    // 4개의 버퍼
    buffers [4][]Event
    curIdx  int

    mu       sync.Mutex
    cond     *sync.Cond
    flushQ   []*[]Event
    shutdown bool
    gzFile   *gzip.Writer
    rawFile  *os.File
    curDate  string

    wg sync.WaitGroup
}

func NewEventLogger(bufSize int, basePath string) (*EventLogger, error) {
    el := &EventLogger{
        bufferSize: bufSize,
        basePath:   basePath,
    }
    el.cond = sync.NewCond(&el.mu)

    // 각 버퍼를 미리 할당
    for i := 0; i < 4; i++ {
        el.buffers[i] = make([]Event, 0, bufSize)
    }

    if err := el.rotateLogFile(); err != nil {
        return nil, err
    }

    // flushRoutine 쓰레드 실행
    el.wg.Add(1)
    go el.flushRoutine()

    return el, nil
}

// Close: 종료 시 버퍼 flush & 파일 닫기
func (el *EventLogger) Close() {
    el.mu.Lock()
    el.shutdown = true
    el.cond.Broadcast()
    el.mu.Unlock()

    // flushRoutine이 종료될 때까지 대기
    el.wg.Wait()

    // 남은 버퍼 모두 flush
    el.flushAll()

    if el.gzFile != nil {
        el.gzFile.Close()
    }
    if el.rawFile != nil {
        el.rawFile.Close()
    }
}

// AddEvent: 현재 버퍼에 Event 추가, 버퍼 꽉 차면 flushQ에 대기시킴
func (el *EventLogger) AddEvent(e Event) {
    el.mu.Lock()
    defer el.mu.Unlock()

    curBuf := &el.buffers[el.curIdx]
    *curBuf = append(*curBuf, e)

    if len(*curBuf) >= el.bufferSize {
        // flush 대기열에 추가
        el.flushQ = append(el.flushQ, curBuf)

        // 새 버퍼 인덱스
        next := el.findNextBuf()
        if next < 0 {
            log.Printf("All buffers full, dropping event.")
        } else {
            el.curIdx = next
        }
        el.cond.Broadcast()
    }
}

// flushRoutine: flushQ가 비어있지 않을 때 버퍼를 파일로 쓰는 스레드
func (el *EventLogger) flushRoutine() {
    defer el.wg.Done()

    ticker := time.NewTicker(1 * time.Second)
    defer ticker.Stop()

    for {
        el.mu.Lock()
        for len(el.flushQ) == 0 && !el.shutdown {
            el.cond.Wait()
        }
        // 종료 상태라면 반환
        if el.shutdown {
            el.mu.Unlock()
            return
        }
        // flushQ에 있는 버퍼를 복사해옴
        targets := el.flushQ
        el.flushQ = nil
        el.mu.Unlock()

        // 날짜 변경 체크(로그 로테이션)
        if err := el.checkRotate(); err != nil {
            log.Printf("checkRotate err: %v", err)
        }

        // 실제 flush
        for _, bufp := range targets {
            el.flushBuffer(*bufp)
            // flush 후 해당 버퍼 비움
            *bufp = (*bufp)[:0]
        }
    }
}

// flushAll: 모든 버퍼를 강제로 파일에 쓰기
func (el *EventLogger) flushAll() {
    if err := el.checkRotate(); err != nil {
        log.Printf("checkRotate err: %v", err)
    }
    for i := 0; i < 4; i++ {
        el.flushBuffer(el.buffers[i])
        el.buffers[i] = el.buffers[i][:0]
    }
}

// findNextBuf: 사용 가능한 빈 버퍼 찾기
func (el *EventLogger) findNextBuf() int {
    for i := 0; i < 4; i++ {
        if i == el.curIdx {
            continue
        }
        if len(el.buffers[i]) < el.bufferSize {
            return i
        }
    }
    return -1
}

// rotateLogFile: 날짜가 바뀔 때마다 새 gz 파일 생성
func (el *EventLogger) rotateLogFile() error {
    if el.gzFile != nil {
        el.gzFile.Close()
        el.gzFile = nil
    }
    if el.rawFile != nil {
        el.rawFile.Close()
        el.rawFile = nil
    }
    now := time.Now()
    dateStr := now.Format("20060102")
    fname := filepath.Join(el.basePath, fmt.Sprintf("%s_raw.log.gz", dateStr))

    rf, err := os.OpenFile(fname, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
    if err != nil {
        return err
    }
    gf := gzip.NewWriter(rf)

    el.gzFile = gf
    el.rawFile = rf
    el.curDate = dateStr
    return nil
}

// checkRotate: 매 초마다 현재 날짜와 비교해 로테이션할지 확인
func (el *EventLogger) checkRotate() error {
    now := time.Now().Format("20060102")
    if now != el.curDate {
        return el.rotateLogFile()
    }
    return nil
}

// flushBuffer: 주어진 버퍼의 이벤트를 모두 gz 파일에 기록
func (el *EventLogger) flushBuffer(buf []Event) {
    if el.gzFile == nil {
        return
    }
    for _, e := range buf {
        line := el.formatEvent(e)
        el.gzFile.Write([]byte(line))
    }
    el.gzFile.Flush()
}

// formatEvent: 간단한 로그 포맷
func (el *EventLogger) formatEvent(e Event) string {
    comm := cStr(e.Comm[:])
    sysc := cStr(e.Syscall[:])
    fn := cStr(e.Filename[:])

    var sb strings.Builder
    sb.WriteString(fmt.Sprintf("[%d] ts=%d pid=%d ppid=%d uid=%d gid=%d sys=%s(%d) comm=%s file=%s cgroup=%d errCnt=%d\n",
        e.Cnt, e.Timestamp, e.Pid, e.Ppid, e.Uid, e.Gid, sysc, e.SyscallNr, comm, fn, e.CgroupId, e.ErrorCnt))

    // execve / execveat 은 argv 출력
    if e.SyscallNr == 59 || e.SyscallNr == 322 { // __NR_execve(59) / __NR_execveat(322)
        for i := 0; i < 10; i++ {
            av := cStr(e.Argv[i][:])
            if av == "" {
                break
            }
            sb.WriteString(fmt.Sprintf("  argv[%d] = %s\n", i, av))
        }
    }
    return sb.String()
}

// cStr: C 스타일 문자열을 Go 문자열로
func cStr(b []byte) string {
    idx := 0
    for ; idx < len(b); idx++ {
        if b[idx] == 0 {
            break
        }
    }
    return string(b[:idx])
}
