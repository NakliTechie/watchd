package alert

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atrium-solutions/watchd/internal/config"
)

const maxSeenEntries = 10000

type Event struct {
	Timestamp  string            `json:"timestamp"`
	Host       string            `json:"host"`
	RuleID     string            `json:"rule_id"`
	Severity   string            `json:"severity"` // P0, P1, P2
	Verdict    string            `json:"verdict"`  // CONFIRMED_HOSTILE, SUSPICIOUS_VERIFY, INFO
	Confidence int               `json:"confidence"`
	ActionHint string            `json:"action_hint,omitempty"`
	Title      string            `json:"title"`
	Details    string            `json:"details"`
	DedupKey   string            `json:"-"`
	Meta       map[string]string `json:"meta,omitempty"`
}

// MaskSecret returns a non-reversible fingerprint for secrets/keys so alerts stay correlatable without leaking values.
func MaskSecret(val string) string {
	if val == "" {
		return "<empty>"
	}
	sum := sha256.Sum256([]byte(val))
	return "sha256:" + hex.EncodeToString(sum[:6])
}

type seenEntry struct {
	at      time.Time
	minRank int // lowest sevRank emitted (0=P0, 1=P1, 2=P2)
}

// Sink is a pluggable alert destination (Slack, Email, SMS, GCP, AWS, etc.).
type Sink interface {
	Name() string
	Send(ctx context.Context, ev Event) error
}

type Dispatcher struct {
	cfg        config.AlertConfig
	hostname   string
	mu         sync.Mutex
	seen       map[string]seenEntry
	file       *os.File
	sinks      map[string]Sink
	queue      chan Event
	stopCtx    context.Context
	stopCancel context.CancelFunc
	wg         sync.WaitGroup
	closed     bool
	total      atomic.Int64
	dropped    atomic.Int64
	failed     atomic.Int64
	Total      int
}

func NewDispatcher(cfg config.AlertConfig, hostname string) (*Dispatcher, error) {
	qSize := cfg.QueueSize
	if qSize <= 0 {
		qSize = 256
	}
	stopCtx, stopCancel := context.WithCancel(context.Background())
	d := &Dispatcher{
		cfg:        cfg,
		hostname:   hostname,
		seen:       make(map[string]seenEntry),
		sinks:      make(map[string]Sink),
		queue:      make(chan Event, qSize),
		stopCtx:    stopCtx,
		stopCancel: stopCancel,
	}
	if cfg.AlertLogFile != "" {
		f, err := os.OpenFile(cfg.AlertLogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
		if err != nil {
			return nil, err
		}
		d.file = f
	}

	if cfg.Sinks.Slack.WebhookURL != "" {
		d.RegisterSink(NewSlackSink(cfg.Sinks.Slack))
	}
	if len(cfg.Sinks.Email.To) > 0 && (cfg.Sinks.Email.Endpoint != "" || cfg.Sinks.Email.SMTPHost != "") {
		d.RegisterSink(NewEmailSink(cfg.Sinks.Email))
	}
	if len(cfg.Sinks.SMS.To) > 0 && cfg.Sinks.SMS.Endpoint != "" {
		d.RegisterSink(NewSMSSink(cfg.Sinks.SMS))
	}
	if cfg.Sinks.GCP.PubSubTopicURL != "" || cfg.Sinks.GCP.CloudLoggingStdout {
		d.RegisterSink(NewGCPSink(cfg.Sinks.GCP))
	}
	if cfg.Sinks.AWS.SNSTopicARN != "" && cfg.Sinks.AWS.Region != "" {
		d.RegisterSink(NewAWSSink(cfg.Sinks.AWS))
	}
	if cfg.Sinks.Ward.SignalsFile != "" || cfg.Sinks.Ward.WebhookURL != "" {
		d.RegisterSink(NewWardSink(cfg.Sinks.Ward))
	}

	d.wg.Add(1)
	go d.worker()
	return d, nil
}

func (d *Dispatcher) RegisterSink(s Sink) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sinks[s.Name()] = s
}

func (d *Dispatcher) SinkNames() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.sinks))
	for k := range d.sinks {
		out = append(out, k)
	}
	return out
}

func (d *Dispatcher) TotalCount() int64 {
	return d.total.Load()
}

func (d *Dispatcher) DroppedCount() int64 {
	return d.dropped.Load()
}

func (d *Dispatcher) FailedCount() int64 {
	return d.failed.Load()
}

func (d *Dispatcher) Close() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	close(d.queue)
	d.mu.Unlock()

	// Allow healthy sinks up to 3s to flush on shutdown, then cancel slow/failing retries cleanly.
	drainTimer := time.AfterFunc(3*time.Second, d.stopCancel)
	d.wg.Wait()
	drainTimer.Stop()
	d.stopCancel()

	d.mu.Lock()
	if d.file != nil {
		_ = d.file.Close()
		d.file = nil
	}
	d.mu.Unlock()
}

func sevRank(s string) int {
	switch s {
	case "P0":
		return 0
	case "P1":
		return 1
	default:
		return 2
	}
}

func (d *Dispatcher) Emit(ev Event) {
	rank := sevRank(ev.Severity)
	if rank > sevRank(d.cfg.MinSeverity) {
		return
	}
	now := time.Now().UTC()
	if ev.Timestamp == "" {
		ev.Timestamp = now.Format(time.RFC3339)
	}
	if ev.Host == "" {
		ev.Host = d.hostname
	}
	if ev.Meta != nil {
		ev.Meta = maps.Clone(ev.Meta)
	}
	enrichVerdict(&ev)

	key := ev.RuleID + "|" + ev.DedupKey
	cooldown := time.Duration(d.cfg.CooldownSeconds) * time.Second

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	if cooldown > 0 {
		if prev, ok := d.seen[key]; ok && now.Sub(prev.at) < cooldown && rank >= prev.minRank {
			d.mu.Unlock()
			return
		}
		if len(d.seen) >= maxSeenEntries {
			for k, e := range d.seen {
				if now.Sub(e.at) > cooldown {
					delete(d.seen, k)
				}
			}
			if len(d.seen) >= maxSeenEntries {
				evict := maxSeenEntries / 10
				for k := range d.seen {
					delete(d.seen, k)
					evict--
					if evict <= 0 {
						break
					}
				}
			}
		}
		d.seen[key] = seenEntry{at: now, minRank: rank}
	}
	d.Total++
	d.total.Add(1)
	b, _ := json.Marshal(ev)
	if !d.cfg.Silent {
		fmt.Println(string(b))
	}
	if d.file != nil {
		if _, err := d.file.Write(append(b, '\n')); err != nil {
			d.failed.Add(1)
		}
	}
	if len(d.sinks) > 0 {
		select {
		case d.queue <- ev:
		default:
			d.dropped.Add(1)
		}
	}
	d.mu.Unlock()
}

func (d *Dispatcher) worker() {
	defer d.wg.Done()
	for ev := range d.queue {
		if d.stopCtx.Err() != nil {
			d.dropped.Add(1)
			continue
		}
		targets := d.resolveSinks(ev.Severity)
		for _, s := range targets {
			if d.stopCtx.Err() != nil {
				d.dropped.Add(1)
				break
			}
			d.deliverWithRetry(s, ev)
		}
	}
}

func (d *Dispatcher) resolveSinks(sev string) []Sink {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.cfg.Routes) > 0 {
		names := d.cfg.Routes[sev]
		out := make([]Sink, 0, len(names))
		for _, n := range names {
			if s, ok := d.sinks[n]; ok {
				out = append(out, s)
			}
		}
		return out
	}
	out := make([]Sink, 0, len(d.sinks))
	for name, s := range d.sinks {
		if name == "sms" && sev != "P0" {
			continue
		}
		out = append(out, s)
	}
	return out
}

func (d *Dispatcher) deliverWithRetry(s Sink, ev Event) {
	backoffs := []time.Duration{0, 500 * time.Millisecond, 1500 * time.Millisecond}
	var lastErr error
	for _, wait := range backoffs {
		if wait > 0 {
			select {
			case <-d.stopCtx.Done():
				d.failed.Add(1)
				return
			case <-time.After(wait):
			}
		}
		if d.stopCtx.Err() != nil {
			d.failed.Add(1)
			return
		}
		ctx, cancel := context.WithTimeout(d.stopCtx, 6*time.Second)
		lastErr = s.Send(ctx, ev)
		cancel()
		if lastErr == nil {
			return
		}
	}
	if lastErr != nil {
		d.failed.Add(1)
	}
}
