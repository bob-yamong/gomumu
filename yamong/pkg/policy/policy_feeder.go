package policy

import (
	"encoding/binary"
	"fmt"
	"log"
	"math"
	"net"
	"strings"

	"github.com/bob-yamong/gomumu/yamong/common"
	"github.com/bob-yamong/gomumu/yamong/pkg/syscalls"
	"github.com/cilium/ebpf"
)

type PolicyFeeder struct {
	matchStore *common.MatchStore
	lsmMap     *ebpf.Map
	tpMap      *ebpf.Map
	networkMap *ebpf.Map
}

func NewPolicyFeeder(lsmMap, tpMap, networkMap *ebpf.Map) *PolicyFeeder {
	feeder := &PolicyFeeder{
		matchStore: common.GetGlobalMatchStore(),
		lsmMap:     lsmMap,
		tpMap:      tpMap,
		networkMap: networkMap,
	}
	feeder.matchStore.SetMatchChangedCallback(feeder.updateBPFMap)
	return feeder
}

func (f *PolicyFeeder) updateBPFMap(match *common.TargetPolicyMatch) {

	key := PolicyKey{
		PidNsID: match.PidNsID,
		MntNsID: match.MntNsID,
	}

	_ = f.lsmMap.Delete(key)
	_ = f.tpMap.Delete(key)
	_ = f.networkMap.Delete(key)

	// policykeys are matched policy cr name array. so do not confuse of naming
	if len(match.PolicyKeys) == 0 {
		log.Printf("Removing policies for container %s", match.TargetKey)
		return
	}

	lsmValue := LSMPolicyValue{
		NumFilePolicies:    0,
		NumNetworkPolicies: 0,
		NumProcessPolicies: 0,
	}
	tpValue := TPPolicyValue{}
	networkValue := NetworkPolicyValue{}

	for _, policyKey := range match.PolicyKeys {
		policy := GetPolicy(policyKey)
		if policy == nil {
			log.Printf("Policy not found: %s", policyKey)
			continue
		}

		for _, policyConfig := range policy.Spec.Policies { // Targets -> Policies
			// Update LSM policies
			if err := updateLSMValue(&lsmValue, policyConfig.LsmPolicies); err != nil {
				log.Printf("Failed to update LSM value for policy %s: %v", policyKey, err)
				continue
			}
			// Update Tracepoint policies
			if len(policyConfig.TracepointPolicy.Syscalls) > 0 {
				for _, syscallName := range policyConfig.TracepointPolicy.Syscalls {
					if err := updateTracepointValue(&tpValue, syscallName); err != nil {
						log.Printf("Failed to update Tracepoint value for policy %s: %v", policyKey, err)
						continue
					}
				}
			}
			// Update Network policies
			for _, netPolicy := range policyConfig.NetworkPolicy {
				if err := updateNetworkValue(&networkValue, netPolicy); err != nil {
					log.Printf("Failed to update Network value for policy %s: %v", policyKey, err)
					continue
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

	if err := f.networkMap.Put(key, networkValue); err != nil {
		log.Printf("Failed to update Network map: %v", err)
	}
	log.Printf("Updated policies for container %s:", match.TargetKey)
	log.Printf("  LSM policies - Files: %d, Network: %d, Process: %d",
		lsmValue.NumFilePolicies,
		lsmValue.NumNetworkPolicies,
		lsmValue.NumProcessPolicies)
	log.Printf("  Network policies - ProtocolFlags: %d, SrcIP: %d, DstIP: %d, SrcPort: %d, DstPort: %d, PacketSizeLimit: %d, IsOutgoing: %d",
		networkValue.ProtocolFlags,
		networkValue.SrcIP,
		networkValue.DstIP,
		networkValue.SrcPort,
		networkValue.DstPort,
		networkValue.PacketSizeLimit,
		networkValue.IsOutgoing)
}

func updateTracepointValue(value *TPPolicyValue, syscallName string) error {
	for nr, name := range syscalls.SyscallNameMap {
		if name == syscallName {
			value.Syscalls[nr] = 1
			break
		}
	}
	return nil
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
	for _, netPolicy := range policies.LsmNetwork {
		if value.NumNetworkPolicies >= MAX_POLICIES_PER_CONTAINER {
			return fmt.Errorf("max network policies reached")
		}

		policy := LsmNetworkPolicy{}

		// Parse IP and subnet mask
		ipStr := netPolicy.IP
		ipAddr, ipNet, err := net.ParseCIDR(ipStr)
		if err != nil {
			// If not CIDR format, try plain IP
			ipAddr = net.ParseIP(ipStr)
			if ipAddr != nil {
				policy.IP = binary.BigEndian.Uint32(ipAddr.To4())
				policy.SubnetMask = 0xFFFFFFFF // Full mask for single IP
			}
		} else {
			policy.IP = binary.BigEndian.Uint32(ipAddr.To4())
			policy.SubnetMask = binary.BigEndian.Uint32(ipNet.Mask)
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

func updateNetworkValue(value *NetworkPolicyValue, netpolicy common.NetworkPolicy) error {
	value.ProtocolFlags = parseProtocolFlags(netpolicy.ProtocolFlags)

	// Parse source IP and subnet mask
	if srcIP := netpolicy.SrcIP; srcIP != "" {
		ipAddr, ipNet, err := net.ParseCIDR(srcIP)
		if err != nil {
			// If not CIDR format, try plain IP
			ipAddr = net.ParseIP(srcIP)
			if ipAddr != nil {
				value.SrcIP = binary.BigEndian.Uint32(ipAddr.To4())
				value.SrcSubnetMask = 0xFFFFFFFF // Full mask for single IP
			}
		} else {
			value.SrcIP = binary.BigEndian.Uint32(ipAddr.To4())
			value.SrcSubnetMask = binary.BigEndian.Uint32(ipNet.Mask)
		}
	}

	// Parse destination IP and subnet mask
	if dstIP := netpolicy.DstIP; dstIP != "" {
		ipAddr, ipNet, err := net.ParseCIDR(dstIP)
		if err != nil {
			// If not CIDR format, try plain IP
			ipAddr = net.ParseIP(dstIP)
			if ipAddr != nil {
				value.DstIP = binary.BigEndian.Uint32(ipAddr.To4())
				value.DstSubnetMask = 0xFFFFFFFF // Full mask for single IP
			}
		} else {
			value.DstIP = binary.BigEndian.Uint32(ipAddr.To4())
			value.DstSubnetMask = binary.BigEndian.Uint32(ipNet.Mask)
		}
	}

	value.SrcPort = netpolicy.SrcPort
	value.DstPort = netpolicy.DstPort
	value.PacketSizeLimit = netpolicy.PacketSizeLimit
	value.IsOutgoing = netpolicy.IsOutgoing

	return nil
}

func parseProtocolFlags(flags string) uint32 {
	var protocolFlags uint32
	if strings.Contains(flags, "TCP") {
		protocolFlags |= PROTOCOL_TCP
	}
	if strings.Contains(flags, "UDP") {
		protocolFlags |= PROTOCOL_UDP
	}
	if strings.Contains(flags, "ICMP") {
		protocolFlags |= PROTOCOL_ICMP
	}
	return protocolFlags
}
