package ebpfmon

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/atrium-solutions/watchd/internal/hostmon"
	"github.com/cilium/ebpf"
)

//go:embed watchd_sensors_bpfel.o
var embeddedBPFObj []byte

var ErrUnsupportedOS = errors.New("eBPF sensors require Linux >= 5.8")

const (
	EventKindExec       uint32 = 1
	EventKindConnect    uint32 = 2
	EventKindModuleLoad uint32 = 3
	EventKindBPFLoad    uint32 = 4
	EventKindPtrace     uint32 = 5
	EventKindRawSocket  uint32 = 6
	EventKindIOCEgress  uint32 = 7
	EventKindLSMPtrace  uint32 = 8

	commLen      = 16
	pathLen      = 128
	argvSlotLen  = 64
	argvMaxSlots = 5

	execEventSize    = 16 + commLen + pathLen + (argvMaxSlots * argvSlotLen) // 480 bytes
	connectEventSize = 20 + commLen                                          // 36 bytes
	simpleEventSize  = 20 + commLen                                          // 36 bytes
)

// SimpleEvent is the decoded kernel record for finit_module, BPF_PROG_LOAD, ptrace, and AF_PACKET.
type SimpleEvent struct {
	Kind uint32
	PID  uint32
	UID  uint32
	Arg0 uint32
	Arg1 uint32
	Comm string
}

// ExecEvent is the decoded kernel sys_enter_execve ringbuf record.
type ExecEvent struct {
	PID      uint32
	UID      uint32
	Comm     string
	Filename string
	Argv     []string
}

// ConnectEvent is the decoded kernel sys_enter_connect ringbuf record.
type ConnectEvent struct {
	PID     uint32
	UID     uint32
	DstIP   string
	DstPort int
	Comm    string
}

// SyncIOCIPv4Map populates the in-kernel cgroup_skb/egress ioc_ipv4 hash map from IPv4 strings.
func SyncIOCIPv4Map(m *ebpf.Map, ips []string) int {
	if m == nil {
		return 0
	}
	loaded := 0
	one := uint8(1)
	for _, raw := range ips {
		ip := net.ParseIP(strings.TrimSpace(raw)).To4()
		if ip == nil {
			continue
		}
		key := binary.LittleEndian.Uint32(ip)
		if err := m.Put(&key, &one); err == nil {
			loaded++
		}
	}
	return loaded
}
func LoadSpec() (*ebpf.CollectionSpec, error) {
	return ebpf.LoadCollectionSpecFromReader(bytes.NewReader(embeddedBPFObj))
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return strings.TrimSpace(string(b))
}

// DecodeRecord decodes a raw BPF ringbuf record into either *ExecEvent or *ConnectEvent.
func DecodeRecord(raw []byte) (any, error) {
	if len(raw) < 4 {
		return nil, fmt.Errorf("short bpf record (%d bytes)", len(raw))
	}
	kind := binary.LittleEndian.Uint32(raw[0:4])
	switch kind {
	case EventKindExec:
		if len(raw) < execEventSize {
			return nil, fmt.Errorf("short exec_event (%d < %d)", len(raw), execEventSize)
		}
		ev := &ExecEvent{
			PID:      binary.LittleEndian.Uint32(raw[4:8]),
			UID:      binary.LittleEndian.Uint32(raw[8:12]),
			Comm:     cString(raw[16 : 16+commLen]),
			Filename: cString(raw[16+commLen : 16+commLen+pathLen]),
		}
		argc := binary.LittleEndian.Uint32(raw[12:16])
		if argc > argvMaxSlots {
			argc = argvMaxSlots
		}
		off := 16 + commLen + pathLen
		for i := uint32(0); i < argc; i++ {
			slot := cString(raw[off : off+argvSlotLen])
			off += argvSlotLen
			if slot != "" {
				ev.Argv = append(ev.Argv, slot)
			}
		}
		return ev, nil

	case EventKindConnect:
		if len(raw) < connectEventSize {
			return nil, fmt.Errorf("short connect_event (%d < %d)", len(raw), connectEventSize)
		}
		ipBytes := raw[12:16]
		ip := net.IPv4(ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3]).String()
		ev := &ConnectEvent{
			PID:     binary.LittleEndian.Uint32(raw[4:8]),
			UID:     binary.LittleEndian.Uint32(raw[8:12]),
			DstIP:   ip,
			DstPort: int(binary.LittleEndian.Uint16(raw[16:18])),
			Comm:    cString(raw[20 : 20+commLen]),
		}
		return ev, nil

	case EventKindModuleLoad, EventKindBPFLoad, EventKindPtrace, EventKindRawSocket, EventKindIOCEgress, EventKindLSMPtrace:
		if len(raw) < simpleEventSize {
			return nil, fmt.Errorf("short simple_event (%d < %d)", len(raw), simpleEventSize)
		}
		return &SimpleEvent{
			Kind: kind,
			PID:  binary.LittleEndian.Uint32(raw[4:8]),
			UID:  binary.LittleEndian.Uint32(raw[8:12]),
			Arg0: binary.LittleEndian.Uint32(raw[12:16]),
			Arg1: binary.LittleEndian.Uint32(raw[16:20]),
			Comm: cString(raw[20 : 20+commLen]),
		}, nil

	default:
		return nil, fmt.Errorf("unknown bpf event kind %d", kind)
	}
}

// DispatchRecord decodes a ringbuf record and routes it into hostmon's real-time evaluators.
func DispatchRecord(hm *hostmon.Monitor, raw []byte, now time.Time) error {
	rec, err := DecodeRecord(raw)
	if err != nil {
		return err
	}
	myPID := uint32(os.Getpid())
	switch ev := rec.(type) {
	case *ExecEvent:
		if ev.PID == myPID {
			return nil
		}
		pidStr := strconv.FormatUint(uint64(ev.PID), 10)
		comm := ev.Comm
		if ev.Filename != "" {
			comm = filepath.Base(ev.Filename)
		}
		cmdline := strings.Join(ev.Argv, " ")
		if cmdline == "" {
			cmdline = ev.Filename
		}
		parentComm := ""
		switch strings.ToLower(comm) {
		case "sh", "bash", "dash", "ash", "zsh":
			parentComm = hostmon.ReadParentComm("/proc", pidStr)
		}
		hm.EvaluateAgenticProcess(pidStr, comm, cmdline, "")
		hm.EvaluateCloudExfilProcess(pidStr, comm, cmdline, ev.Filename, "")
		hm.EvaluateKernelNetCmd(pidStr, comm, cmdline)
		hm.EvaluateV12ExecProcess(pidStr, comm, parentComm, ev.Filename, cmdline)

	case *ConnectEvent:
		if ev.PID == myPID {
			return nil
		}
		pidStr := strconv.FormatUint(uint64(ev.PID), 10)
		hm.EvaluateOutboundConnect(pidStr, ev.Comm, ev.DstIP, ev.DstPort, now)

	case *SimpleEvent:
		if ev.PID == myPID {
			return nil
		}
		pidStr := strconv.FormatUint(uint64(ev.PID), 10)
		hm.EvaluateKernelEvent(ev.Kind, pidStr, ev.Comm, ev.Arg0, ev.Arg1)
	}
	return nil
}
