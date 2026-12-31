//go:build linux

package ebpfmon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/atrium-solutions/watchd/internal/hostmon"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// Run loads the embedded CO-RE eBPF programs, attaches sys_enter_execve and sys_enter_connect
// tracepoints, and streams kernel events into hostmon until ctx is cancelled.
func Run(ctx context.Context, hm *hostmon.Monitor) error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("remove memlock rlimit: %w", err)
	}
	spec, err := LoadSpec()
	if err != nil {
		return fmt.Errorf("load bpf spec: %w", err)
	}
	// Strip BPF LSM programs before NewCollection when the running kernel does not have
	// "bpf" enabled in /sys/kernel/security/lsm, so core tracepoints and cgroup_skb still load.
	if !kernelSupportsBPFLSM() {
		delete(spec.Programs, "handle_lsm_ptrace")
		delete(spec.Programs, "handle_lsm_file_open")
		delete(spec.Programs, "handle_lsm_socket_connect")
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("load bpf collection: %w", err)
	}
	defer coll.Close()

	execProg := coll.Programs["handle_execve"]
	connProg := coll.Programs["handle_connect"]
	eventsMap := coll.Maps["events"]
	if execProg == nil || connProg == nil || eventsMap == nil {
		return fmt.Errorf("embedded bpf object missing expected programs or ringbuf map")
	}

	tpExec, err := link.Tracepoint("syscalls", "sys_enter_execve", execProg, nil)
	if err != nil {
		return fmt.Errorf("attach sys_enter_execve: %w", err)
	}
	defer tpExec.Close()

	tpConn, err := link.Tracepoint("syscalls", "sys_enter_connect", connProg, nil)
	if err != nil {
		return fmt.Errorf("attach sys_enter_connect: %w", err)
	}
	defer tpConn.Close()

	// Optional low-frequency kernel sensors (best-effort attach so locked-down kernels still run execve + connect)
	optionalHooks := []struct {
		tp   string
		prog string
	}{
		{"sys_enter_finit_module", "handle_finit_module"},
		{"sys_enter_bpf", "handle_bpf"},
		{"sys_enter_ptrace", "handle_ptrace"},
		{"sys_enter_socket", "handle_socket"},
	}
	var extraLinks []link.Link
	defer func() {
		for _, l := range extraLinks {
			_ = l.Close()
		}
	}()
	for _, oh := range optionalHooks {
		if p := coll.Programs[oh.prog]; p != nil {
			if l, err := link.Tracepoint("syscalls", oh.tp, p, nil); err == nil {
				extraLinks = append(extraLinks, l)
			}
		}
	}

	// Best-effort cgroup_skb/egress IOC indicator-map attachment (Linux cgroup v2)
	if p := coll.Programs["handle_cgroup_egress"]; p != nil {
		if l, err := link.AttachCgroup(link.CgroupOptions{
			Path:    "/sys/fs/cgroup",
			Attach:  ebpf.AttachCGroupInetEgress,
			Program: p,
		}); err == nil {
			extraLinks = append(extraLinks, l)
		}
	}

	// Best-effort BPF LSM attachments (requires kernel booted with lsm=...,bpf)
	for _, lsmProg := range []string{"handle_lsm_ptrace", "handle_lsm_file_open", "handle_lsm_socket_connect"} {
		if p := coll.Programs[lsmProg]; p != nil {
			if l, err := link.AttachLSM(link.LSMOptions{Program: p}); err == nil {
				extraLinks = append(extraLinks, l)
			}
		}
	}

	rd, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		return fmt.Errorf("open ringbuf reader: %w", err)
	}
	defer rd.Close()

	go func() {
		<-ctx.Done()
		_ = rd.Close()
	}()

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			continue
		}
		_ = DispatchRecord(hm, rec.RawSample, time.Now())
	}
}

func kernelSupportsBPFLSM() bool {
	b, err := os.ReadFile("/sys/kernel/security/lsm")
	if err != nil {
		return false
	}
	for _, tok := range strings.Split(strings.TrimSpace(string(b)), ",") {
		if strings.TrimSpace(tok) == "bpf" {
			return true
		}
	}
	return false
}
