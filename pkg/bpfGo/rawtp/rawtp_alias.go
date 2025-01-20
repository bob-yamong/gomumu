// rawtp_alias.go
package rawtp

import (
    "github.com/cilium/ebpf"
)

// RawtpBpfObjects: 외부에서 쓸 공개 구조체
// 내부에 bpf2go가 생성한 rawtpObjects를 저장하고,
// 접근하고 싶은 필드(ContainerPids, ContainerCgroupId 등)만 대문자로 노출한다.
type RawtpBpfObjects struct {
    inner *rawtpObjects // bpf2go가 생성한 비공개 타입을 여기에 저장

    // 우리가 접근하길 원하는 eBPF Map을 대문자 필드로 선언
    SysEnter          *ebpf.Program
    ContainerPids     *ebpf.Map
    ContainerCgroupId *ebpf.Map
    Events1           *ebpf.Map
    SyscallMap        *ebpf.Map
}

// LoadRawtpBpfObjects: bpf2go의 loadRawtpObjects를 호출하고,
// rawtpObjects를 래핑하여 외부에서 접근 가능한 형태로 만들어 준다.
func LoadRawtpBpfObjects(obj *RawtpBpfObjects, opts *ebpf.CollectionOptions) error {
    // bpf2go가 만든 원본 구조체를 로드
    ro := &rawtpObjects{}
    if err := loadRawtpObjects(ro, opts); err != nil {
        return err
    }

    // 로드 성공 후, 외부에 노출할 구조체에 연결
    obj.inner = ro
    obj.ContainerPids     = ro.rawtpMaps.ContainerPids
    obj.ContainerCgroupId = ro.rawtpMaps.ContainerCgroupId
    obj.Events1           = ro.rawtpMaps.Events1
    obj.SyscallMap        = ro.rawtpMaps.SyscallMap

    return nil
}

// Close: 내부 rawtpObjects를 정리 + 맵, 프로그램 모두 닫기
func (o *RawtpBpfObjects) Close() error {
    if o.inner != nil {
        return o.inner.Close()
    }
    return nil
}
