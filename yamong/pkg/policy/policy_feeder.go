package policy

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"math"
	"net"

	"github.com/bob-yamong/gomumu/yamong/common"
	"github.com/bob-yamong/gomumu/yamong/pkg/container"
	"github.com/bob-yamong/gomumu/yamong/pkg/syscalls"
	"github.com/cilium/ebpf"
)

type PolicyFeeder struct {
	matchStore *common.MatchStore
	lsmMap     *ebpf.Map
	tpMap      *ebpf.Map
}

func NewPolicyFeeder(lsmMap, tpMap *ebpf.Map) *PolicyFeeder {
	feeder := &PolicyFeeder{
		matchStore: common.GetGlobalMatchStore(),
		lsmMap:     lsmMap,
		tpMap:      tpMap,
	}
	feeder.matchStore.SetMatchChangedCallback(feeder.updateBPFMap)
	return feeder
}

func (f *PolicyFeeder) updateBPFMap(match *common.TargetPolicyMatch) {
	containerLister := container.GetGlobalLister()
	if containerLister == nil {
		log.Printf("Container lister not initialized")
		return
	}

	// If no policies, we can skip getting the PID and just try to remove from maps using the last known key
	if len(match.PolicyKeys) == 0 {
		log.Printf("Removing policies for container %s", match.TargetKey)
		// Try to remove from maps if they exist, ignore errors
		if match.LastKey != nil {
			_ = f.lsmMap.Delete(match.LastKey)
			_ = f.tpMap.Delete(match.LastKey)
		}
		return
	}

	// 1. Get container namespace IDs
	containerID := container.ParseContainerdID(match.TargetKey)
	if containerID == "" {
		log.Printf("Invalid container ID format: %s", match.TargetKey)
		return
	}

	// Get container PID from containerd
	ctx := context.Background()
	pid, err := containerLister.GetContainerPID(ctx, containerID)
	if err != nil {
		log.Printf("Failed to get container PID: %v", err)
		return
	}

	// Get namespace IDs for BPF map key
	pidNsID, mntNsID, err := container.GetNamespaceIDs(pid)
	if err != nil {
		log.Printf("Failed to get namespace IDs: %v", err)
		return
	}

	key := PolicyKey{
		PidNsID: pidNsID,
		MntNsID: mntNsID,
	}

	// Store the key for future cleanup
	match.LastKey = key

	// 2. Initialize policy values
	lsmValue := LSMPolicyValue{
		NumFilePolicies:    0,
		NumNetworkPolicies: 0,
		NumProcessPolicies: 0,
	}
	tpValue := TPPolicyValue{}

	// 4. Process each policy
	for _, policyKey := range match.PolicyKeys {
		policy := GetPolicy(policyKey)
		if policy == nil {
			log.Printf("Policy not found: %s", policyKey)
			continue
		}

		// Process each policy configuration
		for _, policyConfig := range policy.Spec.Policies { // Targets -> Policies
			// Update LSM policies
			if err := updateLSMValue(&lsmValue, policyConfig.LsmPolicies); err != nil {
				log.Printf("Failed to update LSM value for policy %s: %v", policyKey, err)
				continue
			}

			// Update Tracepoint policies
			if len(policyConfig.TracepointPolicy.Syscalls) > 0 {
				for _, syscallName := range policyConfig.TracepointPolicy.Syscalls {
					for nr, name := range syscalls.SyscallNameMap {
						if name == syscallName {
							tpValue.Syscalls[nr] = 1
							break
						}
					}
				}
			}
		}
	}

	// 5. Update BPF maps
	if err := f.lsmMap.Put(key, lsmValue); err != nil {
		log.Printf("Failed to update LSM map: %v", err)
	}

	if err := f.tpMap.Put(key, tpValue); err != nil {
		log.Printf("Failed to update TP map: %v", err)
	}

	log.Printf("Updated policies for container %s:", containerID)
	log.Printf("  LSM policies - Files: %d, Network: %d, Process: %d",
		lsmValue.NumFilePolicies,
		lsmValue.NumNetworkPolicies,
		lsmValue.NumProcessPolicies)
}

func updateLSMValue(value *LSMPolicyValue, policies common.LsmPolicy) error {
	// Update File policies
	for _, filePolicy := range policies.File {
		if value.NumFilePolicies >= MAX_POLICIES_PER_CONTAINER {
			return fmt.Errorf("max file policies reached")
		}

		policy := FilePolicy{}
		copy(policy.Path[:], []byte(filePolicy.Path))

		// Convert flags
		for _, flag := range filePolicy.Flags {
			switch flag {
			case "read":
				policy.Flags |= POLICY_FILE_READ
			case "write":
				policy.Flags |= POLICY_FILE_WRITE
			case "exec":
				policy.Flags |= POLICY_FILE_EXEC
			case "append":
				policy.Flags |= POLICY_FILE_APPEND
			case "rename":
				policy.Flags |= POLICY_FILE_RENAME
			case "delete":
				policy.Flags |= POLICY_FILE_DELETE
			case "create":
				policy.Flags |= POLICY_FILE_CREATE
			case "audit":
				policy.Flags |= POLICY_AUDIT
			case "recursive":
				policy.Flags |= POLICY_RECURSIVE
			}
		}

		// Convert UIDs
		for i, uid := range filePolicy.UID {
			if i >= MAX_UID_LIST {
				break
			}
			if uid < 0 || uid > math.MaxUint32 {
				return fmt.Errorf("uid value out of range: %d", uid)
			}
			policy.Uid[i] = uint32(uid)
		}

		value.FilePolicies[value.NumFilePolicies] = policy
		value.NumFilePolicies++
	}

	// Update Network policies
	for _, netPolicy := range policies.Network {
		if value.NumNetworkPolicies >= MAX_POLICIES_PER_CONTAINER {
			return fmt.Errorf("max network policies reached")
		}

		policy := NetworkPolicy{}

		// Convert IP to uint32
		ip := net.ParseIP(netPolicy.IP).To4()
		if ip != nil {
			policy.IP = binary.BigEndian.Uint32(ip)
		}

		if netPolicy.Port < 0 || netPolicy.Port > math.MaxUint16 {
			return fmt.Errorf("port value out of range: %d", netPolicy.Port)
		}
		policy.Port = uint16(netPolicy.Port)	

		if netPolicy.Protocol < 0 || netPolicy.Protocol > math.MaxUint8 {
			return fmt.Errorf("protocol value out of range: %d", netPolicy.Protocol)
		}
		policy.Protocol = uint8(netPolicy.Protocol)

		// Convert flags
		for _, flag := range netPolicy.Flags {
			switch flag {
			case "connect":
				policy.Flags |= POLICY_NET_CONNECT
			case "src":
				policy.Flags |= POLICY_NET_SRC
			case "dst":
				policy.Flags |= POLICY_NET_DST
			case "audit":
				policy.Flags |= POLICY_AUDIT
			}
		}

		// Convert UIDs
		for i, uid := range netPolicy.UID {
			if i >= MAX_UID_LIST {
				break
			}
			if uid < 0 || uid > math.MaxUint32 {
				return fmt.Errorf("uid value out of range: %d", uid)
			}
			policy.Uid[i] = uint32(uid)
		}

		value.NetworkPolicies[value.NumNetworkPolicies] = policy
		value.NumNetworkPolicies++
	}

	// Update Process policies
	for _, procPolicy := range policies.Process {
		if value.NumProcessPolicies >= MAX_POLICIES_PER_CONTAINER {
			return fmt.Errorf("max process policies reached")
		}

		policy := ProcessPolicy{}
		copy(policy.Comm[:], []byte(procPolicy.Comm))

		// Convert flags
		for _, flag := range procPolicy.Flags {
			switch flag {
			case "fork":
				policy.Flags |= POLICY_PROC_FORK
			case "exec":
				policy.Flags |= POLICY_PROC_EXEC
			case "kill":
				policy.Flags |= POLICY_PROC_KILL
			case "setuid":
				policy.Flags |= POLICY_PROC_SETUID
			case "audit":
				policy.Flags |= POLICY_AUDIT
			}
		}

		// Convert UIDs
		for i, uid := range procPolicy.UID {
			if i >= MAX_UID_LIST {
				break
			}
			if uid < 0 || uid > math.MaxUint32 {
				return fmt.Errorf("uid value out of range: %d", uid)
			}
			policy.Uid[i] = uint32(uid)
		}

		value.ProcessPolicies[value.NumProcessPolicies] = policy
		value.NumProcessPolicies++
	}

	return nil
}
