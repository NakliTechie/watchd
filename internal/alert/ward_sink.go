package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/atrium-solutions/watchd/internal/config"
)

const maxTrackedWardIDs = 4096

// WardSignal is the structured signal schema emitted to a JSONL drop-file or local HTTP webhook.
type WardSignal struct {
	ID             string   `json:"id"`
	At             string   `json:"at"`
	Source         string   `json:"source"`
	Kind           string   `json:"kind"`
	Severity       string   `json:"severity"`
	Verdict        string   `json:"verdict,omitempty"`
	Confidence     int      `json:"confidence,omitempty"`
	EvidenceClass  string   `json:"evidence_class,omitempty"`
	Outcome        string   `json:"outcome,omitempty"`
	TargetHost     string   `json:"target_host"`
	Asset          string   `json:"asset"`
	Summary        string   `json:"summary"`
	Classification string   `json:"classification"`
	Indicators     []string `json:"indicators"`
}

// WardSink emits optional alerts to Ward via JSONL drop-file and/or localhost HTTP webhook.
// File and webhook delivery are tracked independently per event ID so webhook retries never
// duplicate local file appends and file errors do not block webhook delivery.
type WardSink struct {
	name         string
	cfg          config.WardSinkCfg
	client       *http.Client
	mu           sync.Mutex
	fileWritten  map[string]struct{}
	fileOrder    []string
	webhookSent  map[string]struct{}
	webhookOrder []string
}

func NewWardSink(cfg config.WardSinkCfg) *WardSink {
	return &WardSink{
		name:        "ward",
		cfg:         cfg,
		client:      &http.Client{Timeout: 5 * time.Second},
		fileWritten: make(map[string]struct{}),
		webhookSent: make(map[string]struct{}),
	}
}

// NewWardFileSink constructs a dedicated Ward JSONL file worker sink so slow storage never blocks webhook delivery.
func NewWardFileSink(cfg config.WardSinkCfg) *WardSink {
	return &WardSink{
		name:        "ward_file",
		cfg:         config.WardSinkCfg{SignalsFile: cfg.SignalsFile},
		fileWritten: make(map[string]struct{}),
		webhookSent: make(map[string]struct{}),
	}
}

// NewWardWebhookSink constructs a dedicated Ward HTTP webhook worker sink independent of file I/O.
func NewWardWebhookSink(cfg config.WardSinkCfg) *WardSink {
	return &WardSink{
		name: "ward_webhook",
		cfg: config.WardSinkCfg{
			WebhookURL:     cfg.WebhookURL,
			BearerTokenEnv: cfg.BearerTokenEnv,
		},
		client:      &http.Client{Timeout: 5 * time.Second},
		fileWritten: make(map[string]struct{}),
		webhookSent: make(map[string]struct{}),
	}
}

func (w *WardSink) Name() string {
	if w.name != "" {
		return w.name
	}
	return "ward"
}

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
		if matched := ev.Meta["matched_indicator"]; matched != "" {
			inds = append(inds, matched)
		}
	}
	cls := "SUSPICIOUS"
	switch ev.Verdict {
	case "CONFIRMED_HOSTILE":
		cls = "PRIMARY"
	case "INFO":
		cls = "CONTEXT"
	case "SUSPICIOUS_VERIFY":
		cls = "SUSPICIOUS"
	}
	ts := ev.Timestamp
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}
	id := ev.ID
	if id == "" {
		id = fmt.Sprintf("WD-%d", time.Now().UTC().UnixNano())
	}
	return WardSignal{
		ID:             id,
		At:             ts,
		Source:         "watchd:" + ev.RuleID,
		Kind:           kind,
		Severity:       sev,
		Verdict:        ev.Verdict,
		Confidence:     ev.Confidence,
		EvidenceClass:  ev.EvidenceClass,
		Outcome:        ev.Outcome,
		TargetHost:     ev.Host,
		Asset:          asset,
		Summary:        ev.Title,
		Classification: cls,
		Indicators:     inds,
	}
}

func recordBoundedID(m map[string]struct{}, order *[]string, id string) {
	if _, exists := m[id]; exists {
		return
	}
	if len(*order) >= maxTrackedWardIDs {
		evict := (*order)[0]
		*order = (*order)[1:]
		delete(m, evict)
	}
	m[id] = struct{}{}
	*order = append(*order, id)
}

func (w *WardSink) Send(ctx context.Context, ev Event) error {
	sig := mapEventToWardSignal(ev)
	payload, err := json.Marshal(sig)
	if err != nil {
		return err
	}

	var (
		wg      sync.WaitGroup
		errMu   sync.Mutex
		errs    []error
		addErr  = func(e error) { errMu.Lock(); errs = append(errs, e); errMu.Unlock() }
	)

	if w.cfg.SignalsFile != "" {
		w.mu.Lock()
		_, alreadyWritten := w.fileWritten[sig.ID]
		w.mu.Unlock()
		if !alreadyWritten {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := w.appendFileCtx(ctx, payload); err != nil {
					addErr(fmt.Errorf("ward signals_file: %w", err))
				} else {
					w.mu.Lock()
					recordBoundedID(w.fileWritten, &w.fileOrder, sig.ID)
					w.mu.Unlock()
				}
			}()
		}
	}

	if w.cfg.WebhookURL != "" {
		w.mu.Lock()
		_, alreadySent := w.webhookSent[sig.ID]
		w.mu.Unlock()
		if !alreadySent {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := w.postWebhook(ctx, payload); err != nil {
					addErr(fmt.Errorf("ward webhook: %w", err))
				} else {
					w.mu.Lock()
					recordBoundedID(w.webhookSent, &w.webhookOrder, sig.ID)
					w.mu.Unlock()
				}
			}()
		}
	}

	wg.Wait()
	return errors.Join(errs...)
}

func (w *WardSink) appendFileCtx(ctx context.Context, line []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		done <- w.appendFile(line)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *WardSink) postWebhook(ctx context.Context, payload []byte) error {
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
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("ward webhook returned HTTP %d", resp.StatusCode)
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
