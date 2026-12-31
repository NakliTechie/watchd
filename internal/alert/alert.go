package alert

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atrium-solutions/watchd/internal/config"
)

const maxSeenEntries = 10000

type Event struct {
	ID            string            `json:"id,omitempty"`
	Timestamp     string            `json:"timestamp"`
	Host          string            `json:"host"`
	RuleID        string            `json:"rule_id"`
	Severity      string            `json:"severity"`                 // P0, P1, P2
	Verdict       string            `json:"verdict"`                  // CONFIRMED_HOSTILE, SUSPICIOUS_VERIFY, INFO
	Confidence    int               `json:"confidence"`               // 0-100
	EvidenceClass string            `json:"evidence_class,omitempty"` // CONFIRMED, HEURISTIC, ANOMALY, INFO
	Outcome       string            `json:"outcome,omitempty"`        // attempted, succeeded, failed, unknown
	ActionHint    string            `json:"action_hint,omitempty"`
	Title         string            `json:"title"`
	Details       string            `json:"details"`
	DedupKey      string            `json:"-"`
	Meta          map[string]string `json:"meta,omitempty"`
}

// SinkDeliveryStats summarizes delivery outcomes for a single configured alert sink.
type SinkDeliveryStats struct {
	Attempted int64 `json:"attempted"`
	Delivered int64 `json:"delivered"`
	Dropped   int64 `json:"dropped"`
	Failed    int64 `json:"failed"`
	Skipped   int64 `json:"skipped"`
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
	minRank int    // lowest sevRank emitted (0=P0, 1=P1, 2=P2)
	eventID string // owning admission event ID for safe failure rollback
}

// Sink is a pluggable alert destination (Slack, Email, SMS, GCP, AWS, etc.).
type Sink interface {
	Name() string
	Send(ctx context.Context, ev Event) error
}

type sinkWorker struct {
	sink      Sink
	p0Queue   chan Event // reserved priority queue for P0 alerts
	queue     chan Event // normal queue for P1/P2 alerts
	seenMu    sync.Mutex
	seen      map[string]seenEntry
	attempted atomic.Int64
	delivered atomic.Int64
	dropped   atomic.Int64
	failed    atomic.Int64
	skipped   atomic.Int64
	closed    bool
}

type Dispatcher struct {
	cfg        config.AlertConfig
	hostname   string
	qSize      int
	mu         sync.Mutex
	seen       map[string]seenEntry
	file       *os.File
	workers    map[string]*sinkWorker
	stopCtx    context.Context
	stopCancel context.CancelFunc
	wg         sync.WaitGroup
	closed     bool
	nextSeq    atomic.Uint64
	total      atomic.Int64
	admitted   atomic.Int64
	delivered  atomic.Int64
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
		qSize:      qSize,
		seen:       make(map[string]seenEntry),
		workers:    make(map[string]*sinkWorker),
		stopCtx:    stopCtx,
		stopCancel: stopCancel,
	}
	if cfg.AlertLogFile != "" {
		f, err := os.OpenFile(cfg.AlertLogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0640)
		if err != nil {
			stopCancel()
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
	if cfg.Sinks.Ward.SignalsFile != "" && cfg.Sinks.Ward.WebhookURL != "" {
		// Decouple Ward file and webhook destinations into independent workers sharing Event.ID.
		d.RegisterSink(NewWardFileSink(cfg.Sinks.Ward))
		d.RegisterSink(NewWardWebhookSink(cfg.Sinks.Ward))
	} else if cfg.Sinks.Ward.SignalsFile != "" || cfg.Sinks.Ward.WebhookURL != "" {
		d.RegisterSink(NewWardSink(cfg.Sinks.Ward))
	}

	return d, nil
}

func (d *Dispatcher) RegisterSink(s Sink) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	if old, exists := d.workers[s.Name()]; exists && !old.closed {
		old.closed = true
		close(old.p0Queue)
		close(old.queue)
	}
	p0Cap := d.qSize / 4
	if p0Cap < 32 {
		p0Cap = 32
	}
	sw := &sinkWorker{
		sink:    s,
		p0Queue: make(chan Event, p0Cap),
		queue:   make(chan Event, d.qSize),
		seen:    make(map[string]seenEntry),
	}
	d.workers[s.Name()] = sw
	// Independent P0 and normal-priority workers per sink so a retrying P1/P2 delivery
	// never delays urgent P0 alerts.
	d.wg.Add(2)
	go d.runSinkP0Worker(sw)
	go d.runSinkNormalWorker(sw)
}

func (d *Dispatcher) SinkNames() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.workers))
	for k := range d.workers {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ResolveSinkNames returns the sorted names of registered sinks that will receive alerts at severity sev.
func (d *Dispatcher) ResolveSinkNames(sev string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	ws := d.resolveWorkersLocked(sev)
	out := make([]string, 0, len(ws))
	for _, w := range ws {
		out = append(out, w.sink.Name())
	}
	sort.Strings(out)
	return out
}

// SinkStats returns a snapshot of per-sink delivery statistics.
func (d *Dispatcher) SinkStats() map[string]SinkDeliveryStats {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make(map[string]SinkDeliveryStats, len(d.workers))
	for name, sw := range d.workers {
		out[name] = SinkDeliveryStats{
			Attempted: sw.attempted.Load(),
			Delivered: sw.delivered.Load(),
			Dropped:   sw.dropped.Load(),
			Failed:    sw.failed.Load(),
			Skipped:   sw.skipped.Load(),
		}
	}
	return out
}

func (d *Dispatcher) TotalCount() int64 {
	return d.total.Load()
}

func (d *Dispatcher) AdmittedCount() int64 {
	return d.admitted.Load()
}

func (d *Dispatcher) DeliveredCount() int64 {
	return d.delivered.Load()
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
	for _, sw := range d.workers {
		if !sw.closed {
			sw.closed = true
			close(sw.p0Queue)
			close(sw.queue)
		}
	}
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

func recordSeenLocked(store map[string]seenEntry, key string, now time.Time, rank int, eventID string, cooldown time.Duration) {
	if len(store) >= maxSeenEntries {
		for k, e := range store {
			if now.Sub(e.at) > cooldown {
				delete(store, k)
			}
		}
		if len(store) >= maxSeenEntries {
			evict := maxSeenEntries / 10
			if evict < 1 {
				evict = 1
			}
			for k := range store {
				delete(store, k)
				evict--
				if evict <= 0 {
					break
				}
			}
		}
	}
	store[key] = seenEntry{at: now, minRank: rank, eventID: eventID}
}

func (d *Dispatcher) Emit(ev Event) {
	rank := sevRank(ev.Severity)
	if rank > sevRank(d.cfg.MinSeverity) {
		return
	}
	now := time.Now().UTC()
	if ev.ID == "" {
		ev.ID = fmt.Sprintf("WD-%d-%d", now.UnixNano(), d.nextSeq.Add(1))
	}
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
	targets := d.resolveWorkersLocked(ev.Severity)

	// Local suppression: if there are no external sinks, dedup locally as before.
	// If external sinks exist, check whether local recording is suppressed AND independently
	// check per-sink cooldowns so a failed enqueue to a sink never suppresses future retry opportunities.
	localSuppressed := false
	if cooldown > 0 {
		if prev, ok := d.seen[key]; ok && now.Sub(prev.at) < cooldown && rank >= prev.minRank {
			localSuppressed = true
		}
	}

	if !localSuppressed {
		if cooldown > 0 {
			recordSeenLocked(d.seen, key, now, rank, ev.ID, cooldown)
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
	}

	// Track skipped sinks (registered but not routed for this severity).
	if len(d.workers) > 0 && !localSuppressed {
		targetSet := make(map[string]bool, len(targets))
		for _, sw := range targets {
			targetSet[sw.sink.Name()] = true
		}
		for name, sw := range d.workers {
			if !targetSet[name] {
				sw.skipped.Add(1)
			}
		}
	}

	// Enqueue into each target sink independently; only mark per-sink dedup AFTER successful admission.
	for _, sw := range targets {
		if sw.closed {
			continue
		}
		sw.seenMu.Lock()
		if cooldown > 0 {
			if prev, ok := sw.seen[key]; ok && now.Sub(prev.at) < cooldown && rank >= prev.minRank {
				sw.seenMu.Unlock()
				continue
			}
		}
		admitted := false
		if ev.Severity == "P0" {
			select {
			case sw.p0Queue <- ev:
				admitted = true
			default:
				select {
				case sw.queue <- ev:
					admitted = true
				default:
				}
			}
		} else {
			select {
			case sw.queue <- ev:
				admitted = true
			default:
			}
		}
		if admitted {
			d.admitted.Add(1)
			if cooldown > 0 {
				recordSeenLocked(sw.seen, key, now, rank, ev.ID, cooldown)
			}
		} else {
			// Do NOT record in sw.seen on drop so next occurrence can enter once queue frees up.
			sw.dropped.Add(1)
			d.dropped.Add(1)
		}
		sw.seenMu.Unlock()
	}
	d.mu.Unlock()
}

func (d *Dispatcher) runSinkP0Worker(sw *sinkWorker) {
	defer d.wg.Done()
	for ev := range sw.p0Queue {
		d.handleSinkEvent(sw, ev)
	}
}

func (d *Dispatcher) runSinkNormalWorker(sw *sinkWorker) {
	defer d.wg.Done()
	for ev := range sw.queue {
		d.handleSinkEvent(sw, ev)
	}
}

func (d *Dispatcher) handleSinkEvent(sw *sinkWorker, ev Event) {
	if d.stopCtx.Err() != nil {
		sw.dropped.Add(1)
		d.dropped.Add(1)
		return
	}
	sw.attempted.Add(1)
	if err := d.deliverWithRetry(sw.sink, ev); err != nil {
		sw.failed.Add(1)
		d.failed.Add(1)
		// Clear sink-specific cooldown on failed delivery ONLY if this admission still owns it,
		// so a failing P1 retry can never erase a newer P0 escalation's cooldown.
		key := ev.RuleID + "|" + ev.DedupKey
		sw.seenMu.Lock()
		if cur, ok := sw.seen[key]; ok && cur.eventID == ev.ID {
			delete(sw.seen, key)
		}
		sw.seenMu.Unlock()
		return
	}
	sw.delivered.Add(1)
	d.delivered.Add(1)
}

func (d *Dispatcher) resolveWorkersLocked(sev string) []*sinkWorker {
	if len(d.cfg.Routes) > 0 {
		names := d.cfg.Routes[sev]
		out := make([]*sinkWorker, 0, len(names))
		seen := make(map[string]bool, len(names))
		add := func(name string) {
			if seen[name] {
				return
			}
			if sw, ok := d.workers[name]; ok {
				seen[name] = true
				out = append(out, sw)
			}
		}
		for _, rawName := range names {
			n := strings.TrimSpace(rawName)
			if n == "ward" {
				add("ward")
				add("ward_file")
				add("ward_webhook")
				continue
			}
			add(n)
		}
		return out
	}
	out := make([]*sinkWorker, 0, len(d.workers))
	for name, sw := range d.workers {
		if name == "sms" && sev != "P0" {
			continue
		}
		out = append(out, sw)
	}
	return out
}

func (d *Dispatcher) deliverWithRetry(s Sink, ev Event) error {
	backoffs := []time.Duration{0, 500 * time.Millisecond, 1500 * time.Millisecond}
	var lastErr error
	for _, wait := range backoffs {
		if wait > 0 {
			select {
			case <-d.stopCtx.Done():
				return d.stopCtx.Err()
			case <-time.After(wait):
			}
		}
		if d.stopCtx.Err() != nil {
			return d.stopCtx.Err()
		}
		ctx, cancel := context.WithTimeout(d.stopCtx, 6*time.Second)
		lastErr = s.Send(ctx, ev)
		cancel()
		if lastErr == nil {
			return nil
		}
	}
	return lastErr
}
