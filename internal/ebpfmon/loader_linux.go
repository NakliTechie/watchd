//go:build linux

package ebpfmon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/atrium-solutions/watchd/internal/hostmon"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// Run loads the embedded CO-RE eBPF programs with default options.
func Run(ctx context.Context, hm *hostmon.Monitor) error {
	return RunWithOptions(ctx, hm, RunOptions{})
}

// RunWithOptions loads the embedded CO-RE eBPF programs, populates the in-kernel ioc_ipv4 map
// on startup and reloads, streams kernel events into hostmon with bounded backoff on errors,
// and reports attachment/drop/decode telemetry into opts.Health.
func RunWithOptions(ctx context.Context, hm *hostmon.Monitor, opts RunOptions) error {
	health := opts.Health
	if err := rlimit.RemoveMemlock(); err != nil {
		health.SetActive(false, "proc_polling", err.Error())
		return fmt.Errorf("remove memlock rlimit: %w", err)
	}
	spec, err := LoadSpec()
	if err != nil {
		health.SetActive(false, "proc_polling", err.Error())
		return fmt.Errorf("load bpf spec: %w", err)
	}
	// Strip BPF LSM programs before NewCollection when the running kernel does not have
	// "bpf" enabled in /sys/kernel/security/lsm, so core tracepoints and cgroup_skb still load.
	if !kernelSupportsBPFLSM() {
		for _, p := range []string{"handle_lsm_ptrace", "handle_lsm_file_open", "handle_lsm_socket_connect"} {
			delete(spec.Programs, p)
			health.RecordAttach(p, errors.New("kernel lsm=bpf not enabled"))
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		health.SetActive(false, "proc_polling", err.Error())
		return fmt.Errorf("load bpf collection: %w", err)
	}
	defer coll.Close()

	execProg := coll.Programs["handle_execve"]
	connProg := coll.Programs["handle_connect"]
	eventsMap := coll.Maps["events"]
	if execProg == nil || connProg == nil || eventsMap == nil {
		err := fmt.Errorf("embedded bpf object missing expected programs or ringbuf map")
		health.SetActive(false, "proc_polling", err.Error())
		return err
	}

	tpExec, err := link.Tracepoint("syscalls", "sys_enter_execve", execProg, nil)
	health.RecordAttach("handle_execve", err)
	if err != nil {
		health.SetActive(false, "proc_polling", err.Error())
		return fmt.Errorf("attach sys_enter_execve: %w", err)
	}
	defer tpExec.Close()

	tpConn, err := link.Tracepoint("syscalls", "sys_enter_connect", connProg, nil)
	health.RecordAttach("handle_connect", err)
	if err != nil {
		health.SetActive(false, "proc_polling", err.Error())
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
			l, lErr := link.Tracepoint("syscalls", oh.tp, p, nil)
			health.RecordAttach(oh.prog, lErr)
			if lErr == nil {
				extraLinks = append(extraLinks, l)
			}
		}
	}

	// Populate ioc_ipv4 map BEFORE attaching cgroup_skb/egress so IOC matching is active immediately.
	iocMap := coll.Maps["ioc_ipv4"]
	syncIOCs := func() {
		if iocMap == nil || opts.IOCProvider == nil {
			return
		}
		stats, syncErr := SyncIOCIPv4MapWithStats(ebpfIOCMapAdapter{m: iocMap}, opts.IOCProvider())
		health.RecordIOCSync(stats, syncErr)
	}
	syncIOCs()

	// Best-effort cgroup_skb/egress IOC indicator-map attachment (Linux cgroup v2)
	if p := coll.Programs["handle_cgroup_egress"]; p != nil {
		l, lErr := link.AttachCgroup(link.CgroupOptions{
			Path:    "/sys/fs/cgroup",
			Attach:  ebpf.AttachCGroupInetEgress,
			Program: p,
		})
		health.RecordAttach("handle_cgroup_egress", lErr)
		if lErr == nil {
			extraLinks = append(extraLinks, l)
		}
	}

	// Best-effort BPF LSM attachments (requires kernel booted with lsm=...,bpf)
	for _, lsmProg := range []string{"handle_lsm_ptrace", "handle_lsm_file_open", "handle_lsm_socket_connect"} {
		if p := coll.Programs[lsmProg]; p != nil {
			l, lErr := link.AttachLSM(link.LSMOptions{Program: p})
			health.RecordAttach(lsmProg, lErr)
			if lErr == nil {
				extraLinks = append(extraLinks, l)
			}
		}
	}

	rd, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		health.SetActive(false, "proc_polling", err.Error())
		return fmt.Errorf("open ringbuf reader: %w", err)
	}
	defer rd.Close()

	health.SetActive(true, "", "")

	// Background goroutine: close reader on ctx cancel, reconcile IOC reloads, and poll ringbuf drops.
	// Wait for the background goroutine to exit BEFORE deferred coll.Close() runs.
	done := make(chan struct{})
	bgDone := make(chan struct{})
	defer func() {
		close(done)
		<-bgDone
	}()
	go func() {
		defer close(bgDone)
		dropsMap := coll.Maps["ringbuf_drops"]
		dropsByTypeMap := coll.Maps["ringbuf_drops_by_type"]
		tk := time.NewTicker(5 * time.Second)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = rd.Close()
				return
			case <-done:
				return
			case <-opts.IOCReloadCh:
				syncIOCs()
			case <-tk.C:
				if dropsMap != nil {
					var k uint32
					var drops uint64
					if err := dropsMap.Lookup(&k, &drops); err == nil {
						health.SetRingbufDrops(drops)
					}
				}
				if dropsByTypeMap != nil {
					byType := make(map[string]uint64)
					for kind := EventKindExec; kind <= EventKindLSMSocketConnect; kind++ {
						k := kind
						var cnt uint64
						if err := dropsByTypeMap.Lookup(&k, &cnt); err == nil && cnt > 0 {
							byType[EventKindName(kind)] = cnt
						}
					}
					health.SetRingbufDropsByType(byType)
				}
			}
		}
	}()

	backoff := 10 * time.Millisecond
	const maxBackoff = 2 * time.Second
	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				health.SetActive(false, "stopped", "")
				return nil
			}
			health.RecordReadError(err)
			if isTerminalReadErr(err) {
				health.SetActive(false, "proc_polling", err.Error())
				return fmt.Errorf("terminal ringbuf read error: %w", err)
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(backoff):
			}
			if backoff < maxBackoff {
				backoff *= 2
				if backoff > maxBackoff {
					backoff = maxBackoff
				}
			}
			continue
		}
		backoff = 10 * time.Millisecond
		now := time.Now()
		if dErr := DispatchRecord(hm, rec.RawSample, now); dErr != nil {
			health.RecordDecodeError(dErr)
			continue
		}
		health.RecordEventDispatched(now)
	}
}

func isTerminalReadErr(err error) bool {
	return errors.Is(err, syscall.EBADF) ||
		errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.ENODEV) ||
		errors.Is(err, syscall.EPERM)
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
