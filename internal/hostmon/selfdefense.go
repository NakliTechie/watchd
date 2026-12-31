package hostmon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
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
	SensorHealth  any    `json:"sensor_health,omitempty"`
}

// HeartbeatSender pushes periodic heartbeats to a user-configured external endpoint.
type HeartbeatSender struct {
	cfg    config.SelfDefenseCfg
	client *http.Client
}

func NewHeartbeatSender(cfg config.SelfDefenseCfg) *HeartbeatSender {
	return &HeartbeatSender{
		cfg: cfg,
		client: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func redactEndpoint(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "<invalid-url>"
	}
	return u.Scheme + "://" + u.Host
}

func isLocalTestHost(host string) bool {
	h := strings.ToLower(strings.Split(host, ":")[0])
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// Send delivers a single heartbeat to cfg.HeartbeatURL (POST JSON by default, or GET for ping URLs).
func (h *HeartbeatSender) Send(ctx context.Context, payload HeartbeatPayload) error {
	target := strings.TrimSpace(h.cfg.HeartbeatURL)
	if target == "" {
		return nil
	}
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("invalid heartbeat URL")
	}
	method := strings.ToUpper(strings.TrimSpace(h.cfg.HeartbeatMethod))
	if method == "" {
		method = http.MethodPost
	}
	if method != http.MethodPost && method != http.MethodGet {
		return fmt.Errorf("unsupported heartbeat method %q", method)
	}

	var token string
	if h.cfg.HeartbeatBearerEnv != "" {
		if u.Scheme != "https" && !isLocalTestHost(u.Host) {
			return fmt.Errorf("refusing to send bearer token over non-HTTPS endpoint %s", redactEndpoint(target))
		}
		token = strings.TrimSpace(os.Getenv(h.cfg.HeartbeatBearerEnv))
		if token == "" {
			return fmt.Errorf("configured heartbeat_bearer_env %q is empty", h.cfg.HeartbeatBearerEnv)
		}
	}

	var req *http.Request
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
		return fmt.Errorf("heartbeat request build failed for %s", redactEndpoint(target))
	}
	req.Header.Set("User-Agent", "watchd-heartbeat/"+payload.Version)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return fmt.Errorf("heartbeat transport failed for %s", redactEndpoint(target))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("heartbeat endpoint %s returned HTTP %d", redactEndpoint(target), resp.StatusCode)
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

// MaintenanceActive reports whether a fresh, time-bounded maintenance sentinel file exists
// (or the explicit MaintenanceTokenEnv is set). Sentinel files auto-expire after MaintenanceMaxMinutes.
func MaintenanceActive(cfg config.SelfDefenseCfg) bool {
	if maintFile := strings.TrimSpace(cfg.MaintenanceFile); maintFile != "" {
		if info, err := os.Stat(maintFile); err == nil && info.Mode().IsRegular() {
			maxMin := cfg.MaintenanceMaxMinutes
			if maxMin <= 0 {
				maxMin = 60
			}
			age := time.Since(info.ModTime())
			if age >= -1*time.Minute && age <= time.Duration(maxMin)*time.Minute {
				return true
			}
		}
	}
	envName := strings.TrimSpace(cfg.MaintenanceTokenEnv)
	if envName != "" && strings.TrimSpace(os.Getenv(envName)) != "" {
		return true
	}
	return false
}

// EmitShutdownTamper emits a P0 WATCHD-TAMPER alert on unexpected shutdown unless maintenance mode is active.
func EmitShutdownTamper(cfg config.SelfDefenseCfg, disp *alert.Dispatcher, reason string) {
	if !cfg.AlertOnShutdown || MaintenanceActive(cfg) {
		return
	}
	hint := cfg.MaintenanceFile
	if hint == "" {
		hint = cfg.MaintenanceTokenEnv
	}
	disp.Emit(alert.Event{
		RuleID:   "WATCHD-TAMPER",
		Severity: "P0",
		Title:    "watchd Received Unexpected Shutdown Signal",
		Details:  fmt.Sprintf("reason=%s (touch %s for planned maintenance)", reason, hint),
		DedupKey: "watchd-shutdown|" + reason,
		Meta:     map[string]string{"asset": "daemon:watchd"},
	})
}

// ConfigIntegrityWatcher hashes watchd's own config file and rules.d JSON files and fires WATCHD-TAMPER on unexpected edits.
type ConfigIntegrityWatcher struct {
	cfg        config.SelfDefenseCfg
	cfgPath    string
	rulesDir   string
	disp       *alert.Dispatcher
	mu         sync.Mutex
	baseline   map[string]string
	unreadable int64
}

func NewConfigIntegrityWatcher(cfg config.SelfDefenseCfg, cfgPath, rulesDir string, disp *alert.Dispatcher) *ConfigIntegrityWatcher {
	w := &ConfigIntegrityWatcher{
		cfg:      cfg,
		cfgPath:  cfgPath,
		rulesDir: rulesDir,
		disp:     disp,
	}
	w.baseline, _ = w.snapshot()
	return w
}

func (w *ConfigIntegrityWatcher) UnreadableCount() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.unreadable
}

func (w *ConfigIntegrityWatcher) snapshot() (present map[string]string, unreadable map[string]bool) {
	present = make(map[string]string)
	unreadable = make(map[string]bool)
	if w.cfgPath != "" {
		if h, err := hashRegularFileSHA256(w.cfgPath); err == nil {
			present[w.cfgPath] = h
		} else if !os.IsNotExist(err) {
			unreadable[w.cfgPath] = true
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
					present[full] = h
				} else if !os.IsNotExist(err) {
					unreadable[full] = true
				}
			}
		} else if !os.IsNotExist(err) {
			unreadable[w.rulesDir] = true
		}
	}
	return present, unreadable
}

// CheckOnce compares current hashes against the baseline and emits P0 WATCHD-TAMPER on any
// confirmed modification, addition, or deletion. Transient read failures retain the prior trusted
// digest instead of emitting false deletion/recreation alerts.
func (w *ConfigIntegrityWatcher) CheckOnce() {
	if !w.cfg.WatchConfigIntegrity || MaintenanceActive(w.cfg) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	cur, unreadable := w.snapshot()
	next := make(map[string]string, len(cur))
	for k, v := range cur {
		next[k] = v
	}

	for path, prevHash := range w.baseline {
		if newHash, ok := cur[path]; ok {
			if newHash != prevHash {
				w.disp.Emit(alert.Event{
					RuleID:   "WATCHD-TAMPER",
					Severity: "P0",
					Title:    "watchd Config or Rules File Modified on Disk",
					Details:  fmt.Sprintf("path=%s prev_sha256=%s new_sha256=%s", path, prevHash, newHash),
					DedupKey: "tamper-mod|" + path + "|" + newHash,
					Meta:     map[string]string{"asset": "file:" + path},
				})
			}
			continue
		}
		// Path not in cur: distinguish confirmed-absent vs transient unreadable.
		if unreadable[path] || unreadable[filepath.Dir(path)] || classifyMissingFile(path) == fileStateUnreadable {
			w.unreadable++
			next[path] = prevHash
			continue
		}
		w.disp.Emit(alert.Event{
			RuleID:   "WATCHD-TAMPER",
			Severity: "P0",
			Title:    "watchd Config or Rules File Deleted",
			Details:  fmt.Sprintf("path=%s prev_sha256=%s", path, prevHash),
			DedupKey: "tamper-del|" + path,
			Meta:     map[string]string{"asset": "file:" + path},
		})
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
	w.baseline = next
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
