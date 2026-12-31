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
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/atrium-solutions/watchd/internal/hostmon"
	"github.com/cilium/ebpf"
)

//go:embed watchd_sensors_bpfel.o
var embeddedBPFObj []byte

var ErrUnsupportedOS = errors.New("eBPF sensors require Linux >= 5.8")

const (
	EventKindExec             uint32 = 1
	EventKindConnect          uint32 = 2
	EventKindModuleLoad       uint32 = 3
	EventKindBPFLoad          uint32 = 4
	EventKindPtrace           uint32 = 5
	EventKindRawSocket        uint32 = 6
	EventKindIOCEgress        uint32 = 7
	EventKindLSMPtrace        uint32 = 8
	EventKindLSMFileOpen      uint32 = 9
	EventKindLSMSocketConnect uint32 = 10

	commLen      = 16
	pathLen      = 128
	argvSlotLen  = 64
	argvMaxSlots = 5

	execEventSize    = 16 + commLen + pathLen + (argvMaxSlots * argvSlotLen) // 480 bytes
	connectEventSize = 20 + commLen                                          // 36 bytes
	simpleEventSize  = 20 + commLen                                          // 36 bytes
)

// SimpleEvent is the decoded kernel record for finit_module, BPF_PROG_LOAD, ptrace, AF_PACKET, IOC egress, and LSM hooks.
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

// IOCMap abstracts the kernel ioc_ipv4 hash map for production and unit-tested synchronization.
type IOCMap interface {
	Put(key, value any) error
	Delete(key any) error
	Keys() ([]uint32, error)
}

type ebpfIOCMapAdapter struct {
	m *ebpf.Map
}

func (a ebpfIOCMapAdapter) Put(key, value any) error { return a.m.Put(key, value) }
func (a ebpfIOCMapAdapter) Delete(key any) error     { return a.m.Delete(key) }
func (a ebpfIOCMapAdapter) Keys() ([]uint32, error) {
	var keys []uint32
	var k uint32
	var v uint8
	iter := a.m.Iterate()
	for iter.Next(&k, &v) {
		keys = append(keys, k)
	}
	if err := iter.Err(); err != nil {
		return nil, err
	}
	return keys, nil
}

// IOCSyncStats reports the outcome of reconciling userspace IPv4 indicators into the kernel map.
type IOCSyncStats struct {
	Expected  int `json:"expected"`
	Installed int `json:"installed"`
	Removed   int `json:"removed"`
	Rejected  int `json:"rejected"`
	Errors    int `json:"errors"`
}

// EventKindName returns a stable human-readable name for a kernel event kind ID.
func EventKindName(kind uint32) string {
	switch kind {
	case EventKindExec:
		return "exec"
	case EventKindConnect:
		return "connect"
	case EventKindModuleLoad:
		return "module_load"
	case EventKindBPFLoad:
		return "bpf_load"
	case EventKindPtrace:
		return "ptrace"
	case EventKindRawSocket:
		return "raw_socket"
	case EventKindIOCEgress:
		return "ioc_egress"
	case EventKindLSMPtrace:
		return "lsm_ptrace"
	case EventKindLSMFileOpen:
		return "lsm_file_open"
	case EventKindLSMSocketConnect:
		return "lsm_socket_connect"
	default:
		return fmt.Sprintf("kind_%d", kind)
	}
}

// SensorHealthSnapshot captures the runtime health and coverage state of kernel eBPF sensors.
type SensorHealthSnapshot struct {
	Enabled            bool              `json:"enabled"`
	Active             bool              `json:"active"`
	FallbackMode       string            `json:"fallback_mode,omitempty"`
	AttachedPrograms   []string          `json:"attached_programs,omitempty"`
	FailedPrograms     map[string]string `json:"failed_programs,omitempty"`
	IOCSync            IOCSyncStats      `json:"ioc_sync"`
	LastReadAt         string            `json:"last_read_at,omitempty"`
	EventsDispatched   int64             `json:"events_dispatched"`
	DecodeErrors       int64             `json:"decode_errors"`
	ReadErrors         int64             `json:"read_errors"`
	RingbufDrops       uint64            `json:"ringbuf_drops"`
	RingbufDropsByType map[string]uint64 `json:"ringbuf_drops_by_type,omitempty"`
	LastError          string            `json:"last_error,omitempty"`
}

// HealthRegistry tracks live eBPF attachment, IOC sync, decode errors, and ringbuf drop counters.
type HealthRegistry struct {
	mu                 sync.Mutex
	enabled            bool
	active             bool
	fallbackMode       string
	attachedPrograms   map[string]bool
	failedPrograms     map[string]string
	iocSync            IOCSyncStats
	lastReadAt         time.Time
	eventsDispatched   int64
	decodeErrors       int64
	readErrors         int64
	ringbufDrops       uint64
	ringbufDropsByType map[string]uint64
	lastError          string
}

func NewHealthRegistry(enabled bool) *HealthRegistry {
	return &HealthRegistry{
		enabled:          enabled,
		attachedPrograms: make(map[string]bool),
		failedPrograms:   make(map[string]string),
	}
}

func (h *HealthRegistry) RecordAttach(prog string, err error) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err == nil {
		h.attachedPrograms[prog] = true
		delete(h.failedPrograms, prog)
	} else {
		h.failedPrograms[prog] = err.Error()
	}
}

func (h *HealthRegistry) SetActive(active bool, fallbackMode, lastErr string) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.active = active
	h.fallbackMode = fallbackMode
	if lastErr != "" {
		h.lastError = lastErr
	}
}

func (h *HealthRegistry) RecordIOCSync(stats IOCSyncStats, err error) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.iocSync = stats
	if err != nil {
		h.lastError = err.Error()
	}
}

func (h *HealthRegistry) RecordEventDispatched(now time.Time) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.eventsDispatched++
	h.lastReadAt = now
}

func (h *HealthRegistry) RecordDecodeError(err error) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.decodeErrors++
	if err != nil {
		h.lastError = err.Error()
	}
}

func (h *HealthRegistry) RecordReadError(err error) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.readErrors++
	if err != nil {
		h.lastError = err.Error()
	}
}

func (h *HealthRegistry) SetRingbufDrops(drops uint64) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ringbufDrops = drops
}

func (h *HealthRegistry) SetRingbufDropsByType(byType map[string]uint64) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(byType) == 0 {
		h.ringbufDropsByType = nil
		return
	}
	cp := make(map[string]uint64, len(byType))
	for k, v := range byType {
		if v > 0 {
			cp[k] = v
		}
	}
	h.ringbufDropsByType = cp
}

func (h *HealthRegistry) Snapshot() SensorHealthSnapshot {
	if h == nil {
		return SensorHealthSnapshot{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	attached := make([]string, 0, len(h.attachedPrograms))
	for p := range h.attachedPrograms {
		attached = append(attached, p)
	}
	sort.Strings(attached)
	var failed map[string]string
	if len(h.failedPrograms) > 0 {
		failed = make(map[string]string, len(h.failedPrograms))
		for k, v := range h.failedPrograms {
			failed[k] = v
		}
	}
	lastRead := ""
	if !h.lastReadAt.IsZero() {
		lastRead = h.lastReadAt.UTC().Format(time.RFC3339)
	}
	var dropsByType map[string]uint64
	if len(h.ringbufDropsByType) > 0 {
		dropsByType = make(map[string]uint64, len(h.ringbufDropsByType))
		for k, v := range h.ringbufDropsByType {
			dropsByType[k] = v
		}
	}
	return SensorHealthSnapshot{
		Enabled:            h.enabled,
		Active:             h.active,
		FallbackMode:       h.fallbackMode,
		AttachedPrograms:   attached,
		FailedPrograms:     failed,
		IOCSync:            h.iocSync,
		LastReadAt:         lastRead,
		EventsDispatched:   h.eventsDispatched,
		DecodeErrors:       h.decodeErrors,
		ReadErrors:         h.readErrors,
		RingbufDrops:       h.ringbufDrops,
		RingbufDropsByType: dropsByType,
		LastError:          h.lastError,
	}
}

// RunOptions configures IOC map synchronization and health reporting for RunWithOptions.
type RunOptions struct {
	IOCProvider func() []string
	IOCReloadCh <-chan struct{}
	Health      *HealthRegistry
}

// SyncIOCIPv4Map populates the in-kernel cgroup_skb/egress ioc_ipv4 hash map from IPv4 strings.
func SyncIOCIPv4Map(m *ebpf.Map, ips []string) int {
	if m == nil {
		return 0
	}
	stats, _ := SyncIOCIPv4MapWithStats(ebpfIOCMapAdapter{m: m}, ips)
	return stats.Installed
}

// SyncIOCIPv4MapWithStats reconciles additions and removals in the kernel ioc_ipv4 map
// and reports expected, installed, removed, rejected, and error counts.
func SyncIOCIPv4MapWithStats(m IOCMap, ips []string) (IOCSyncStats, error) {
	var stats IOCSyncStats
	if m == nil {
		return stats, errors.New("ioc_ipv4 map is nil")
	}
	desired := make(map[uint32]bool, len(ips))
	for _, raw := range ips {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		ip := net.ParseIP(s).To4()
		if ip == nil {
			stats.Rejected++
			continue
		}
		key := binary.LittleEndian.Uint32(ip)
		desired[key] = true
	}
	stats.Expected = len(desired)

	existingKeys, err := m.Keys()
	var errs []error
	if err != nil {
		stats.Errors++
		errs = append(errs, fmt.Errorf("iterate ioc_ipv4: %w", err))
	}
	existing := make(map[uint32]bool, len(existingKeys))
	for _, k := range existingKeys {
		existing[k] = true
		if !desired[k] {
			key := k
			if delErr := m.Delete(&key); delErr != nil {
				stats.Errors++
				errs = append(errs, fmt.Errorf("delete stale ioc key %d: %w", k, delErr))
			} else {
				stats.Removed++
			}
		}
	}

	one := uint8(1)
	for k := range desired {
		key := k
		if err := m.Put(&key, &one); err != nil {
			stats.Errors++
			errs = append(errs, fmt.Errorf("put ioc key %d: %w", k, err))
		} else {
			stats.Installed++
		}
	}
	return stats, errors.Join(errs...)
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

// DecodeRecord decodes a raw BPF ringbuf record into *ExecEvent, *ConnectEvent, or *SimpleEvent.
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

	case EventKindModuleLoad, EventKindBPFLoad, EventKindPtrace, EventKindRawSocket,
		EventKindIOCEgress, EventKindLSMPtrace, EventKindLSMFileOpen, EventKindLSMSocketConnect:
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

// DispatchRecord decodes a ringbuf record and routes it into hostmon's real-time evaluators
// using the same feature toggles and parent-resolution predicate as /proc polling.
func DispatchRecord(hm *hostmon.Monitor, raw []byte, now time.Time) error {
	return DispatchRecordWithProcRoot(hm, "/proc", raw, now)
}

// DispatchRecordWithProcRoot allows tests to inject a synthetic procRoot for parent resolution.
func DispatchRecordWithProcRoot(hm *hostmon.Monitor, procRoot string, raw []byte, now time.Time) error {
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
		if hostmon.NeedsParentComm(comm) {
			parentComm = hostmon.ReadParentComm(procRoot, pidStr)
		}
		hm.DispatchEBPFExec(pidStr, comm, parentComm, ev.Filename, cmdline)

	case *ConnectEvent:
		if ev.PID == myPID {
			return nil
		}
		pidStr := strconv.FormatUint(uint64(ev.PID), 10)
		hm.DispatchEBPFConnect(pidStr, ev.Comm, ev.DstIP, ev.DstPort, now)

	case *SimpleEvent:
		if ev.PID == myPID {
			return nil
		}
		pidStr := strconv.FormatUint(uint64(ev.PID), 10)
		hm.DispatchEBPFKernelEvent(ev.Kind, pidStr, ev.Comm, ev.Arg0, ev.Arg1, now)
	}
	return nil
}
