package hostmon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

// HeartbeatPayload is posted to the configured external dead-man's-switch endpoint.
type HeartbeatPayload struct {
	Host          string `json:"host"`
	PID           int    `json:"pid"`
	Version       string `json:"version"`
	Timestamp     string `json:"ts"`
	UptimeSeconds int64  `json:"uptime_s"`
	AlertsEmitted int64  `json:"alerts_emitted"`
}

// HeartbeatSender pushes periodic heartbeats to a user-configured external endpoint.
type HeartbeatSender struct {
	cfg    config.SelfDefenseCfg
	client *http.Client
}

func NewHeartbeatSender(cfg config.SelfDefenseCfg) *HeartbeatSender {
	return &HeartbeatSender{
		cfg:    cfg,
		client: &http.Client{Timeout: 5 * time.Second},
	}
}

// Send delivers a single heartbeat to cfg.HeartbeatURL (POST JSON by default, or GET for ping URLs).
func (h *HeartbeatSender) Send(ctx context.Context, payload HeartbeatPayload) error {
	target := strings.TrimSpace(h.cfg.HeartbeatURL)
	if target == "" {
		return nil
	}
	method := strings.ToUpper(strings.TrimSpace(h.cfg.HeartbeatMethod))
	if method == "" {
		method = http.MethodPost
	}

	var req *http.Request
	var err error
	if method == http.MethodGet {
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	} else {
		body, mErr := json.Marshal(payload)
		if mErr != nil {
			return mErr
		}
		req, err = http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
		}
	}
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "watchd-heartbeat/"+payload.Version)
	if h.cfg.HeartbeatBearerEnv != "" {
		if tok := strings.TrimSpace(os.Getenv(h.cfg.HeartbeatBearerEnv)); tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("heartbeat endpoint returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// RunLoop sends an immediate startup heartbeat and then ticks every HeartbeatIntervalSeconds until ctx is cancelled.
func (h *HeartbeatSender) RunLoop(ctx context.Context, buildPayload func() HeartbeatPayload) {
	if strings.TrimSpace(h.cfg.HeartbeatURL) == "" {
		return
	}
	interval := time.Duration(h.cfg.HeartbeatIntervalSeconds) * time.Second
	if interval < 5*time.Second {
		interval = 60 * time.Second
	}
	if err := h.Send(ctx, buildPayload()); err != nil {
		log.Printf("watchd heartbeat startup error: %v", err)
	}

	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			if err := h.Send(ctx, buildPayload()); err != nil {
				log.Printf("watchd heartbeat error: %v", err)
			}
		}
	}
}

// MaintenanceActive reports whether the configured maintenance token env var is set to a non-empty value.
func MaintenanceActive(cfg config.SelfDefenseCfg) bool {
	envName := strings.TrimSpace(cfg.MaintenanceTokenEnv)
	if envName == "" {
		envName = "WATCHD_MAINTENANCE_TOKEN"
	}
	return strings.TrimSpace(os.Getenv(envName)) != ""
}

// EmitShutdownTamper emits a P0 WATCHD-TAMPER alert on unexpected shutdown unless maintenance mode is active.
func EmitShutdownTamper(cfg config.SelfDefenseCfg, disp *alert.Dispatcher, reason string) {
	if !cfg.AlertOnShutdown || MaintenanceActive(cfg) {
		return
	}
	disp.Emit(alert.Event{
		RuleID:   "WATCHD-TAMPER",
		Severity: "P0",
		Title:    "watchd Received Unexpected Shutdown Signal",
		Details:  fmt.Sprintf("reason=%s (set %s for planned maintenance)", reason, cfg.MaintenanceTokenEnv),
		DedupKey: "watchd-shutdown|" + reason,
		Meta:     map[string]string{"asset": "daemon:watchd"},
	})
}

// ConfigIntegrityWatcher hashes watchd's own config file and rules.d JSON files and fires WATCHD-TAMPER on unexpected edits.
type ConfigIntegrityWatcher struct {
	cfg      config.SelfDefenseCfg
	cfgPath  string
	rulesDir string
	disp     *alert.Dispatcher
	mu       sync.Mutex
	baseline map[string]string
}

func NewConfigIntegrityWatcher(cfg config.SelfDefenseCfg, cfgPath, rulesDir string, disp *alert.Dispatcher) *ConfigIntegrityWatcher {
	w := &ConfigIntegrityWatcher{
		cfg:      cfg,
		cfgPath:  cfgPath,
		rulesDir: rulesDir,
		disp:     disp,
		baseline: make(map[string]string),
	}
	w.baseline = w.snapshot()
	return w
}

func (w *ConfigIntegrityWatcher) snapshot() map[string]string {
	out := make(map[string]string)
	if w.cfgPath != "" {
		if h, err := hashRegularFileSHA256(w.cfgPath); err == nil {
			out[w.cfgPath] = h
		}
	}
	if w.rulesDir != "" {
		if entries, err := os.ReadDir(w.rulesDir); err == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
					continue
				}
				full := filepath.Join(w.rulesDir, e.Name())
				if h, err := hashRegularFileSHA256(full); err == nil {
					out[full] = h
				}
			}
		}
	}
	return out
}

// CheckOnce compares current hashes against the baseline and emits P0 WATCHD-TAMPER on any modification or deletion.
func (w *ConfigIntegrityWatcher) CheckOnce() {
	if !w.cfg.WatchConfigIntegrity || MaintenanceActive(w.cfg) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	cur := w.snapshot()
	for path, prevHash := range w.baseline {
		newHash, ok := cur[path]
		if !ok {
			w.disp.Emit(alert.Event{
				RuleID:   "WATCHD-TAMPER",
				Severity: "P0",
				Title:    "watchd Config or Rules File Deleted",
				Details:  fmt.Sprintf("path=%s prev_sha256=%s", path, prevHash),
				DedupKey: "tamper-del|" + path,
				Meta:     map[string]string{"asset": "file:" + path},
			})
		} else if newHash != prevHash {
			w.disp.Emit(alert.Event{
				RuleID:   "WATCHD-TAMPER",
				Severity: "P0",
				Title:    "watchd Config or Rules File Modified on Disk",
				Details:  fmt.Sprintf("path=%s prev_sha256=%s new_sha256=%s", path, prevHash, newHash),
				DedupKey: "tamper-mod|" + path + "|" + newHash,
				Meta:     map[string]string{"asset": "file:" + path},
			})
		}
	}
	for path, newHash := range cur {
		if _, seen := w.baseline[path]; !seen {
			w.disp.Emit(alert.Event{
				RuleID:   "WATCHD-TAMPER",
				Severity: "P0",
				Title:    "Unexpected New watchd Rules File Added",
				Details:  fmt.Sprintf("path=%s sha256=%s", path, newHash),
				DedupKey: "tamper-add|" + path + "|" + newHash,
				Meta:     map[string]string{"asset": "file:" + path},
			})
		}
	}
	w.baseline = cur
}

func (w *ConfigIntegrityWatcher) Run(ctx context.Context, interval time.Duration) {
	if !w.cfg.WatchConfigIntegrity {
		return
	}
	if interval < 5*time.Second {
		interval = 30 * time.Second
	}
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			w.CheckOnce()
		}
	}
}
