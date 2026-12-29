package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/atrium-solutions/watchd/internal/config"
)

// WardSignal is the structured signal schema emitted to a JSONL drop-file or local HTTP webhook.
type WardSignal struct {
	ID             string   `json:"id"`
	At             string   `json:"at"`
	Source         string   `json:"source"`
	Kind           string   `json:"kind"`
	Severity       string   `json:"severity"`
	TargetHost     string   `json:"target_host"`
	Asset          string   `json:"asset"`
	Summary        string   `json:"summary"`
	Classification string   `json:"classification"`
	Indicators     []string `json:"indicators"`
}

// WardSink emits optional alerts to Ward via JSONL drop-file and/or localhost HTTP webhook.
type WardSink struct {
	cfg    config.WardSinkCfg
	client *http.Client
	mu     sync.Mutex
}

func NewWardSink(cfg config.WardSinkCfg) *WardSink {
	return &WardSink{
		cfg:    cfg,
		client: &http.Client{Timeout: 5 * time.Second},
	}
}

func (w *WardSink) Name() string { return "ward" }

func mapEventToWardSignal(ev Event) WardSignal {
	sev := "medium"
	switch ev.Severity {
	case "P0":
		sev = "critical"
	case "P1":
		sev = "high"
	case "P2":
		sev = "medium"
	}
	kind := "probing"
	lowRule := strings.ToLower(ev.RuleID + " " + ev.Title)
	switch {
	case strings.Contains(lowRule, "sql") || strings.Contains(lowRule, "ddl") || strings.Contains(lowRule, "db"):
		kind = "sqli_probe"
	case strings.Contains(lowRule, "ioc"):
		kind = "ioc_primary"
	case strings.Contains(lowRule, "bruteforce") || strings.Contains(lowRule, "brute_force"):
		kind = "brute_force"
	case strings.Contains(lowRule, "2fa") || strings.Contains(lowRule, "otp") || strings.Contains(lowRule, "spray"):
		kind = "otp_flood"
	case strings.Contains(lowRule, "egress") || strings.Contains(lowRule, "metadata"):
		kind = "egress_anomaly"
	case strings.Contains(lowRule, "host") || strings.Contains(lowRule, "cron") || strings.Contains(lowRule, "ssh"):
		kind = "host_anomaly"
	}
	asset := "/"
	if ev.Meta != nil {
		if p := ev.Meta["path"]; p != "" {
			asset = p
		} else if a := ev.Meta["asset"]; a != "" {
			asset = a
		}
	}
	var inds []string
	if ev.Meta != nil {
		if ip := ev.Meta["ip"]; ip != "" {
			inds = append(inds, ip)
		}
	}
	cls := "PRIMARY"
	if ev.Verdict == "INFO" {
		cls = "CONTEXT"
	}
	ts := ev.Timestamp
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	return WardSignal{
		ID:             fmt.Sprintf("WD-%d", time.Now().UTC().UnixNano()),
		At:             ts,
		Source:         "watchd:" + ev.RuleID,
		Kind:           kind,
		Severity:       sev,
		TargetHost:     ev.Host,
		Asset:          asset,
		Summary:        ev.Title,
		Classification: cls,
		Indicators:     inds,
	}
}

func (w *WardSink) Send(ctx context.Context, ev Event) error {
	sig := mapEventToWardSignal(ev)
	payload, err := json.Marshal(sig)
	if err != nil {
		return err
	}

	if w.cfg.SignalsFile != "" {
		if err := w.appendFile(payload); err != nil {
			return err
		}
	}
	if w.cfg.WebhookURL != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.cfg.WebhookURL, bytes.NewReader(payload))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		if w.cfg.BearerTokenEnv != "" {
			if tok := os.Getenv(w.cfg.BearerTokenEnv); tok != "" {
				req.Header.Set("Authorization", "Bearer "+tok)
			}
		}
		resp, err := w.client.Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("ward webhook returned HTTP %d", resp.StatusCode)
		}
	}
	return nil
}

func (w *WardSink) appendFile(line []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if info, err := os.Lstat(w.cfg.SignalsFile); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to append to symlink %s", w.cfg.SignalsFile)
	}
	if err := os.MkdirAll(filepath.Dir(w.cfg.SignalsFile), 0750); err != nil {
		return err
	}
	f, err := os.OpenFile(w.cfg.SignalsFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}
