package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
	"github.com/atrium-solutions/watchd/internal/dbmon"
	"github.com/atrium-solutions/watchd/internal/ebpfmon"
	"github.com/atrium-solutions/watchd/internal/feeds"
	"github.com/atrium-solutions/watchd/internal/hostmon"
	"github.com/atrium-solutions/watchd/internal/hunt"
	"github.com/atrium-solutions/watchd/internal/rules"
	"github.com/atrium-solutions/watchd/internal/tailer"
)

var version = "1.0.0"

type DaemonStatus struct {
	Version           string   `json:"version"`
	Host              string   `json:"host"`
	PID               int      `json:"pid"`
	StartedAt         string   `json:"started_at"`
	UpdatedAt         string   `json:"updated_at"`
	UptimeSeconds     int64    `json:"uptime_seconds"`
	MemAllocMB        float64  `json:"mem_alloc_mb"`
	MemSysMB          float64  `json:"mem_sys_mb"`
	LinesScanned      int64    `json:"lines_scanned"`
	AlertsEmitted     int64    `json:"alerts_emitted"`
	AlertsDropped     int64    `json:"alerts_dropped"`
	AlertsFailed      int64    `json:"alerts_failed"`
	LoadedCustomRules int      `json:"loaded_custom_rules"`
	WindowMapEntries  int      `json:"window_map_entries"`
	ActiveSinks       []string `json:"active_sinks"`
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	sub := os.Args[1]
	switch sub {
	case "run":
		cmdRun(os.Args[2:])
	case "scan":
		cmdScan(os.Args[2:])
	case "hunt":
		cmdHunt(os.Args[2:])
	case "sync-feeds":
		cmdSyncFeeds(os.Args[2:])
	case "import-sigma":
		cmdImportSigma(os.Args[2:])
	case "gen-decoy":
		cmdGenDecoy(os.Args[2:])
	case "validate":
		cmdValidate(os.Args[2:])
	case "test-alert":
		cmdTestAlert(os.Args[2:])
	case "reload":
		cmdReload(os.Args[2:])
	case "status":
		cmdStatus(os.Args[2:])
	case "manifest":
		cmdManifest()
	case "version", "-version", "--version":
		fmt.Printf("watchd v%s\n", version)
	case "-h", "--help", "help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand: %s\n\n", sub)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Printf(`watchd v%s — 24x7 silent Linux security watcher

Usage:
  watchd run        -config <path> [-rules <dir>] [-heartbeat-url <url>] [-silent]
  watchd sync-feeds   -out <rules.d/threatdefence.json> [-base-url <url>]
  watchd import-sigma -in <sigma.yml|dir> -out <rules.d/sigma.json>
  watchd gen-decoy    [-out <path/.env.backup>]
  watchd scan       -file <path> [-stdin] -type <http_json|nginx_access|sql_errorlog|audit_delim|audit_csv|mysql_slow|smtp|ssh_auth> [-config <path>] [-rules <dir>] [-notify]
  watchd hunt       -indicators <json|csv> [-json] [-ward-signals <jsonl>] <path...>
  watchd validate   -config <path> [-rules <dir>]
  watchd test-alert -config <path> [-severity <P0|P1|P2>]
  watchd reload     [-config <path>] [-pidfile <path>]
  watchd status     [-config <path>] [-statusfile <path>]
  watchd manifest
  watchd version
`, version)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write symlink %s", path)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".watchd-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}

func removeOwnedPIDFile(path string, myPID int) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid == myPID {
		_ = os.Remove(path)
	}
}

func cmdRun(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	rulesDir := fs.String("rules", "", "Optional rules.d directory override")
	heartbeatURL := fs.String("heartbeat-url", "", "Optional external dead-man's-switch heartbeat URL override")
	silent := fs.Bool("silent", false, "Suppress stdout alert printing (daemon mode)")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}
	if *rulesDir != "" {
		cfg.RulesDir = *rulesDir
	}
	if *heartbeatURL != "" {
		cfg.SelfDefense.HeartbeatURL = *heartbeatURL
	}
	if *silent {
		cfg.Alert.Silent = true
	}

	disp, err := alert.NewDispatcher(cfg.Alert, cfg.HostName)
	if err != nil {
		log.Fatalf("failed to init alert dispatcher: %v", err)
	}

	eng := rules.New(cfg, disp)
	dbm := dbmon.New(cfg.DBMonitor, disp)

	myPID := os.Getpid()
	if cfg.PIDFile != "" {
		if err := writeFileAtomic(cfg.PIDFile, []byte(strconv.Itoa(myPID)+"\n"), 0640); err != nil {
			disp.Close()
			log.Fatalf("failed to write pidfile %s: %v", cfg.PIDFile, err)
		}
		defer removeOwnedPIDFile(cfg.PIDFile, myPID)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var wg sync.WaitGroup

	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	defer signal.Stop(hupCh)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case <-hupCh:
				if cfg.RulesDir != "" {
					if err := eng.ReloadRulesDir(cfg.RulesDir); err != nil {
						log.Printf("SIGHUP reload rejected: %v", err)
					} else if !cfg.Alert.Silent {
						log.Printf("SIGHUP hot-reloaded rules from %s (%d custom rules)", cfg.RulesDir, eng.LoadedCustomRules())
					}
				}
			}
		}
	}()

	if !cfg.Alert.Silent {
		log.Printf("watchd v%s starting on host=%s (inputs=%d, rules_dir=%q, db_mon=%v, host_mon=%v, sinks=%v)",
			version, cfg.HostName, len(cfg.LogInputs), cfg.RulesDir, cfg.DBMonitor.Enabled, cfg.HostMonitor.Enabled, disp.SinkNames())
	}

	startedAt := time.Now().UTC()

	wg.Add(2)
	go func() { defer wg.Done(); eng.StartSweeper(ctx) }()
	go func() { defer wg.Done(); eng.StartHotReloader(ctx) }()

	if cfg.StatusFile != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			writeStatus := func() {
				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				st := DaemonStatus{
					Version:           version,
					Host:              cfg.HostName,
					PID:               myPID,
					StartedAt:         startedAt.Format(time.RFC3339),
					UpdatedAt:         time.Now().UTC().Format(time.RFC3339),
					UptimeSeconds:     int64(time.Since(startedAt).Seconds()),
					MemAllocMB:        float64(ms.Alloc) / (1024 * 1024),
					MemSysMB:          float64(ms.Sys) / (1024 * 1024),
					LinesScanned:      eng.LinesScanned() + dbm.LinesScanned(),
					AlertsEmitted:     disp.TotalCount(),
					AlertsDropped:     disp.DroppedCount(),
					AlertsFailed:      disp.FailedCount(),
					LoadedCustomRules: eng.LoadedCustomRules(),
					WindowMapEntries:  eng.WindowMapSizes(),
					ActiveSinks:       disp.SinkNames(),
				}
				if b, err := json.MarshalIndent(st, "", "  "); err == nil {
					_ = writeFileAtomic(cfg.StatusFile, b, 0640)
				}
			}
			writeStatus()
			tk := time.NewTicker(10 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tk.C:
					writeStatus()
				}
			}
		}()
	}

	for _, inp := range cfg.LogInputs {
		in := inp
		handler := routeHandler(in.Type, eng, dbm)
		wg.Add(1)
		go func() {
			defer wg.Done()
			tailer.Tail(ctx, in.Path, handler)
		}()
	}

	if cfg.DBMonitor.Enabled {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dbm.Run(ctx)
		}()
	}
	if cfg.HostMonitor.Enabled {
		hm := hostmon.New(cfg.HostMonitor, cfg.Allowlist.OutboundExtIPs, disp)
		wg.Add(1)
		go func() {
			defer wg.Done()
			hm.Run(ctx)
		}()
		if cfg.HostMonitor.EnableEBPF {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := ebpfmon.Run(ctx, hm); err != nil && !cfg.Alert.Silent {
					log.Printf("watchd ebpfmon unavailable (%v); continuing with /proc polling", err)
				}
			}()
		}
	}
	if cfg.SelfDefense.HeartbeatURL != "" {
		hb := hostmon.NewHeartbeatSender(cfg.SelfDefense)
		wg.Add(1)
		go func() {
			defer wg.Done()
			hb.RunLoop(ctx, func() hostmon.HeartbeatPayload {
				return hostmon.HeartbeatPayload{
					Host:          cfg.HostName,
					PID:           myPID,
					Version:       version,
					Timestamp:     time.Now().UTC().Format(time.RFC3339),
					UptimeSeconds: int64(time.Since(startedAt).Seconds()),
					AlertsEmitted: disp.TotalCount(),
				}
			})
		}()
	}
	if cfg.SelfDefense.WatchConfigIntegrity && (*cfgPath != "" || cfg.RulesDir != "") {
		cw := hostmon.NewConfigIntegrityWatcher(cfg.SelfDefense, *cfgPath, cfg.RulesDir, disp)
		wg.Add(1)
		go func() {
			defer wg.Done()
			cw.Run(ctx, 30*time.Second)
		}()
	}

	<-ctx.Done()
	hostmon.EmitShutdownTamper(cfg.SelfDefense, disp, "signal")
	wg.Wait()
	disp.Close()
}

func cmdScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	rulesDir := fs.String("rules", "", "Optional rules.d directory")
	filePath := fs.String("file", "", "Log file to scan (.log, .log.gz, .csv)")
	useStdin := fs.Bool("stdin", false, "Read log lines from stdin")
	logType := fs.String("type", "http_json", "Log type: http_json, audit_delim, audit_csv, mysql_slow, smtp, ssh_auth")
	notify := fs.Bool("notify", false, "Dispatch alerts to configured remote sinks and alert_log_file (default: stdout only)")
	_ = fs.Parse(args)

	if *filePath == "" && !*useStdin {
		fmt.Fprintln(os.Stderr, "scan requires -file <path> or -stdin")
		os.Exit(1)
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}
	if *rulesDir != "" {
		cfg.RulesDir = *rulesDir
	}
	cfg.Alert.Silent = false
	if !*notify {
		cfg.Alert.AlertLogFile = ""
		cfg.Alert.SlackWebhookURL = ""
		cfg.Alert.Sinks = config.AlertSinksCfg{}
	}

	disp, err := alert.NewDispatcher(cfg.Alert, cfg.HostName)
	if err != nil {
		log.Fatalf("failed to init alert dispatcher: %v", err)
	}
	eng := rules.New(cfg, disp)
	dbm := dbmon.New(cfg.DBMonitor, disp)
	handler := routeHandler(*logType, eng, dbm)

	if *useStdin {
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			handler(sc.Text())
		}
		if err := sc.Err(); err != nil {
			log.Fatalf("stdin read error: %v", err)
		}
	} else {
		if err := tailer.ReplayFile(*filePath, handler); err != nil {
			log.Fatalf("scan failed: %v", err)
		}
	}
	disp.Close()
	totalLines := eng.LinesScanned() + dbm.LinesScanned()
	fmt.Fprintf(os.Stderr, "Scan complete: %d lines scanned, %d alert(s) emitted.\n", totalLines, disp.TotalCount())
}

func cmdValidate(args []string) {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	rulesDir := fs.String("rules", "", "Optional rules.d directory")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "INVALID config: %v\n", err)
		os.Exit(1)
	}
	dir := cfg.RulesDir
	if *rulesDir != "" {
		dir = *rulesDir
	}
	cb, err := rules.LoadAndCompileDir(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "INVALID rules dir %q: %v\n", dir, err)
		os.Exit(1)
	}
	fmt.Printf("OK: config valid (inputs=%d, ioc_ips=%d) | rules_dir=%q (%d files, %d custom regex rules, %d bundle IOC IPs)\n",
		len(cfg.LogInputs), len(cfg.IOCs.AttackerIPs), dir, cb.SourceCount, len(cb.RegexRules), len(cb.AttackerIPs))
}

func cmdTestAlert(args []string) {
	fs := flag.NewFlagSet("test-alert", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	sev := fs.String("severity", "P1", "Severity to test: P0, P1, P2")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}
	cfg.Alert.CooldownSeconds = 0
	cfg.Alert.MinSeverity = "P2"
	cfg.Alert.Silent = false

	disp, err := alert.NewDispatcher(cfg.Alert, cfg.HostName)
	if err != nil {
		log.Fatalf("failed to init alert dispatcher: %v", err)
	}
	disp.Emit(alert.Event{
		RuleID:   "TEST-ALERT",
		Severity: *sev,
		Title:    "Synthetic Test Alert from watchd CLI",
		Details:  fmt.Sprintf("Testing configured alert sinks %v on host %s (v%s)", disp.SinkNames(), cfg.HostName, version),
		DedupKey: "cli-test",
	})
	disp.Close()
	if disp.FailedCount() > 0 {
		fmt.Fprintf(os.Stderr, "Test alert had %d delivery failure(s) across sinks %v\n", disp.FailedCount(), disp.SinkNames())
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "Test alert dispatched to sinks: %v\n", disp.SinkNames())
}

func cmdReload(args []string) {
	fs := flag.NewFlagSet("reload", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	pidFile := fs.String("pidfile", "", "Path to PID file")
	_ = fs.Parse(args)

	pf := *pidFile
	if pf == "" {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			log.Fatalf("failed to load config: %v", err)
		}
		pf = cfg.PIDFile
	}
	b, err := os.ReadFile(pf)
	if err != nil {
		log.Fatalf("cannot read pidfile %s: %v", pf, err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid <= 1 {
		log.Fatalf("invalid pid %d in %s (must be > 1)", pid, pf)
	}
	if err := syscall.Kill(pid, syscall.SIGHUP); err != nil {
		log.Fatalf("failed to send SIGHUP to pid %d: %v", pid, err)
	}
	fmt.Printf("Sent SIGHUP reload signal to watchd (pid %d)\n", pid)
}

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("config", "", "Path to JSON config file")
	statusFile := fs.String("statusfile", "", "Path to status JSON file")
	_ = fs.Parse(args)

	sf := *statusFile
	if sf == "" {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			log.Fatalf("failed to load config: %v", err)
		}
		sf = cfg.StatusFile
	}
	b, err := os.ReadFile(sf)
	if err != nil {
		log.Fatalf("cannot read status file %s (is daemon running?): %v", sf, err)
	}
	fmt.Println(string(b))
}

func cmdHunt(args []string) {
	fs := flag.NewFlagSet("hunt", flag.ExitOnError)
	indPath := fs.String("indicators", "", "Path to IOC indicators.json or indicators.csv")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON report")
	wardSignals := fs.String("ward-signals", "", "Optional structured signals JSONL path to emit PRIMARY hits")
	_ = fs.Parse(args)

	if *indPath == "" || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: watchd hunt -indicators <json|csv> [-json] [-ward-signals <jsonl>] <path...>")
		os.Exit(2)
	}
	inds, err := hunt.LoadIndicators(*indPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load indicators: %v\n", err)
		os.Exit(2)
	}
	rep := hunt.Run(fs.Args(), inds)

	if *wardSignals != "" && rep.PrimaryHits > 0 {
		sink := alert.NewWardSink(config.WardSinkCfg{SignalsFile: *wardSignals})
		for _, h := range rep.Hits {
			if h.Classification != "PRIMARY" {
				continue
			}
			_ = sink.Send(context.Background(), alert.Event{
				RuleID:   "HUNT-IOC-PRIMARY",
				Severity: "P0",
				Verdict:  "CONFIRMED_HOSTILE",
				Title:    fmt.Sprintf("Offline IOC PRIMARY hit (%s x%d in %s)", h.Indicator, h.Count, h.File),
				Meta:     map[string]string{"asset": h.File, "ip": h.Indicator},
			})
		}
	}

	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("watchd hunt: files_read=%d primary=%d context=%d embedded_only=%d not_read=%d\n",
			rep.FilesRead, rep.PrimaryHits, rep.ContextHits, rep.EmbeddedOnly, len(rep.NotRead))
		for _, h := range rep.Hits {
			fmt.Printf("  %-13s %-24s count=%d file=%s first=%s last=%s\n",
				h.Classification, h.Indicator, h.Count, h.File, h.FirstSeen, h.LastSeen)
		}
		for _, nr := range rep.NotRead {
			fmt.Printf("  NOT_READ      %s\n", nr)
		}
	}
	os.Exit(rep.ExitCode)
}

func routeHandler(logType string, eng *rules.Engine, dbm *dbmon.Monitor) func(string) {
	switch logType {
	case "nginx_access":
		return eng.ProcessNginxAccessLine
	case "sql_errorlog":
		return eng.ProcessSQLErrorLogLine
	case "audit_delim":
		return eng.ProcessAuditDelimLine
	case "audit_csv":
		return eng.ProcessAuditCSVLine
	case "mysql_slow":
		return dbm.ProcessSlowLogLine
	case "smtp":
		return eng.ProcessSMTPLine
	case "ssh_auth":
		return eng.ProcessSSHAuthLine
	case "syslog":
		return eng.ProcessSyslogLine
	default:
		return eng.ProcessHTTPJSONLine
	}
}

func cmdSyncFeeds(args []string) {
	fs := flag.NewFlagSet("sync-feeds", flag.ExitOnError)
	outPath := fs.String("out", "", "Output path for generated rules.d JSON bundle")
	baseURL := fs.String("base-url", feeds.DefaultThreatDefenceBaseURL, "Base URL for ThreatDefence/agentic-attack-detections")
	_ = fs.Parse(args)

	if *outPath == "" {
		fmt.Fprintln(os.Stderr, "sync-feeds requires -out <path/to/threatdefence.json>")
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res, err := feeds.SyncThreatDefence(ctx, *baseURL)
	if err != nil {
		log.Fatalf("sync-feeds failed: %v", err)
	}
	if err := writeFileAtomic(*outPath, res.BundleBytes, 0640); err != nil {
		log.Fatalf("sync-feeds write failed: %v", err)
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(os.Stderr, "sync-feeds warning: %s\n", w)
	}
	fmt.Printf("sync-feeds: wrote %s (ips=%d, uas=%d, rules=%d, sha256=%s)\n",
		*outPath, res.IPCount, res.UACount, len(res.Bundle.RegexRules), res.BundleSHA)
}

func cmdImportSigma(args []string) {
	fs := flag.NewFlagSet("import-sigma", flag.ExitOnError)
	inPath := fs.String("in", "", "Sigma YAML file or directory to convert")
	outPath := fs.String("out", "", "Output path for generated rules.d JSON bundle")
	_ = fs.Parse(args)

	if *inPath == "" || *outPath == "" {
		fmt.Fprintln(os.Stderr, "import-sigma requires -in <sigma.yml|dir> and -out <path/to/sigma.json>")
		os.Exit(1)
	}
	res, err := feeds.ImportSigmaPath(*inPath)
	if err != nil {
		log.Fatalf("import-sigma failed: %v", err)
	}
	if err := writeFileAtomic(*outPath, res.BundleBytes, 0640); err != nil {
		log.Fatalf("import-sigma write failed: %v", err)
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(os.Stderr, "import-sigma note: %s\n", w)
	}
	fmt.Printf("import-sigma: wrote %s (converted=%d, skipped=%d, sha256=%s)\n",
		*outPath, res.Converted, res.Skipped, res.BundleSHA)
}

func cmdGenDecoy(args []string) {
	fs := flag.NewFlagSet("gen-decoy", flag.ExitOnError)
	outPath := fs.String("out", "", "Optional output path for randomized honey .env file")
	_ = fs.Parse(args)

	decoy, err := feeds.GenerateDecoyEnv()
	if err != nil {
		log.Fatalf("gen-decoy failed: %v", err)
	}
	if *outPath != "" {
		f, err := os.OpenFile(*outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0640)
		if err != nil {
			log.Fatalf("gen-decoy refused to overwrite or create %s: %v", *outPath, err)
		}
		if _, err := f.WriteString(decoy.EnvContent); err != nil {
			_ = f.Close()
			log.Fatalf("gen-decoy write failed: %v", err)
		}
		if err := f.Close(); err != nil {
			log.Fatalf("gen-decoy close failed: %v", err)
		}
		fmt.Fprintf(os.Stderr, "gen-decoy: wrote %s\n", *outPath)
	} else {
		fmt.Print(decoy.EnvContent)
	}
	fmt.Fprintf(os.Stderr, "Add these canary_keys to watchd config iocs.canary_keys:\n")
	for _, k := range decoy.CanaryKeys {
		fmt.Fprintf(os.Stderr, "  %q\n", k)
	}
}
