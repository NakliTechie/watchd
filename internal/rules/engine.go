package rules

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
)

var (
	reSQLi        = regexp.MustCompile(`(?i)(union\s+select|information_schema|unhex\s*\(|hex\s*\(|benchmark\s*\(|sleep\s*\(|pg_sleep\s*\(|waitfor\s+delay|dbms_pipe|'\s*(or|and)\s*['\d\w]+=)`)
	reBadUA       = regexp.MustCompile(`(?i)(sqlmap|nuclei|nikto|ffuf|gobuster|burp|hydra|masscan|acunetix)`)
	reProbeDomain = regexp.MustCompile(`(?i)(probe\d+|totallyfake|poc\d+|zzqqxx)`)
	reNumericHex  = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	reFromEmail   = regexp.MustCompile(`(?i)"from"\s*:\s*\{\s*"email"\s*:\s*"([^"]+)"`)
	reWebhookURL  = regexp.MustCompile(`(?i)(https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|ngrok\.|webhook\.site|pipedream\.net|requestbin|oast\.|interact\.sh|burpcollaborator)`)
	reIPv4        = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)
	reSMTPUser    = regexp.MustCompile(`(?i)(?:sasl_username|user|username)=([a-zA-Z0-9._@+-]+)`)
	reSSHAccept   = regexp.MustCompile(`Accepted\s+(?:publickey|password|keyboard-interactive)\s+for\s+(\S+)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})`)
	reSSHFail     = regexp.MustCompile(`(?:Failed password|Invalid user).*?from\s+(\d{1,3}(?:\.\d{1,3}){3})`)
)

type windowNode struct {
	key        string
	ts         time.Time
	prev, next *windowNode
}

// windowSet tracks distinct keys with their latest timestamp in a ts-ascending doubly-linked list.
// Head is always the oldest timestamp; tail is always the newest timestamp.
type windowSet struct {
	entries  map[string]*windowNode
	head     *windowNode // oldest ts
	tail     *windowNode // newest ts
	lastSeen time.Time
}

func newWindowSet() *windowSet {
	return &windowSet{entries: make(map[string]*windowNode)}
}

func (w *windowSet) unlink(n *windowNode) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		w.head = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		w.tail = n.prev
	}
	n.prev = nil
	n.next = nil
}

// insertSorted inserts n into the ts-ascending list (O(1) when chronological at tail).
func (w *windowSet) insertSorted(n *windowNode) {
	if w.tail == nil {
		w.head = n
		w.tail = n
		n.prev = nil
		n.next = nil
		return
	}
	// Fast path: chronological arrival at tail.
	if !n.ts.Before(w.tail.ts) {
		n.prev = w.tail
		n.next = nil
		w.tail.next = n
		w.tail = n
		return
	}
	// Out-of-order arrival: walk backward from tail to find insertion point.
	cur := w.tail.prev
	for cur != nil && n.ts.Before(cur.ts) {
		cur = cur.prev
	}
	if cur == nil {
		// Insert at head.
		n.prev = nil
		n.next = w.head
		w.head.prev = n
		w.head = n
		return
	}
	// Insert after cur.
	n.prev = cur
	n.next = cur.next
	if cur.next != nil {
		cur.next.prev = n
	} else {
		w.tail = n
	}
	cur.next = n
}

func (w *windowSet) prune(cutoff time.Time) {
	for w.head != nil && w.head.ts.Before(cutoff) {
		n := w.head
		w.unlink(n)
		delete(w.entries, n.key)
	}
}

func (w *windowSet) touch(key string, now time.Time) {
	if now.After(w.lastSeen) {
		w.lastSeen = now
	}
	if n, exists := w.entries[key]; exists {
		// Never overwrite a newer timestamp with an older late-arriving one.
		if !now.After(n.ts) {
			return
		}
		n.ts = now
		w.unlink(n)
		w.insertSorted(n)
		return
	}
	if len(w.entries) >= 2000 && w.head != nil {
		oldest := w.head
		w.unlink(oldest)
		delete(w.entries, oldest.key)
	}
	n := &windowNode{key: key, ts: now}
	w.entries[key] = n
	w.insertSorted(n)
}

// tacticObs records one independent request observation timestamp for multi-tactic correlation.
type tacticObs struct {
	id uint64
	ts time.Time
}

// tacticState tracks distinct tactics and independent request observations separately so
// repeating an existing tactic in a later request never overwrites an earlier request's observation ID.
type tacticState struct {
	tactics  *windowSet
	obs      []tacticObs
	lastSeen time.Time
}

func newTacticState() *tacticState {
	return &tacticState{tactics: newWindowSet()}
}

func (ts *tacticState) prune(cutoff time.Time) {
	ts.tactics.prune(cutoff)
	keep := ts.obs[:0]
	for _, o := range ts.obs {
		if !o.ts.Before(cutoff) {
			keep = append(keep, o)
		}
	}
	ts.obs = keep
}

// DetectorMapStats exposes bounded-map eviction and late/capacity rejection counts per detector.
type DetectorMapStats struct {
	Size       int   `json:"size"`
	Evictions  int64 `json:"evictions"`
	Rejections int64 `json:"rejections"`
}

type lruNode[V any] struct {
	key        string
	val        V
	prev, next *lruNode[V]
}

// lruMap is an O(1) bounded LRU map used across all sliding-window detectors.
type lruMap[V any] struct {
	name       string
	items      map[string]*lruNode[V]
	head       *lruNode[V] // least recently used
	tail       *lruNode[V] // most recently used
	evictions  int64
	rejections int64
}

func newLRUMap[V any](name string) *lruMap[V] {
	return &lruMap[V]{
		name:  name,
		items: make(map[string]*lruNode[V]),
	}
}

func (m *lruMap[V]) len() int { return len(m.items) }

func (m *lruMap[V]) unlink(n *lruNode[V]) {
	if n.prev != nil {
		n.prev.next = n.next
	} else {
		m.head = n.next
	}
	if n.next != nil {
		n.next.prev = n.prev
	} else {
		m.tail = n.prev
	}
	n.prev = nil
	n.next = nil
}

func (m *lruMap[V]) pushTail(n *lruNode[V]) {
	n.prev = m.tail
	n.next = nil
	if m.tail != nil {
		m.tail.next = n
	} else {
		m.head = n
	}
	m.tail = n
}

func (m *lruMap[V]) get(key string) (V, bool) {
	n, ok := m.items[key]
	if !ok {
		var zero V
		return zero, false
	}
	if n != m.tail {
		m.unlink(n)
		m.pushTail(n)
	}
	return n.val, true
}

func (m *lruMap[V]) put(key string, val V, maxCap int) {
	if n, ok := m.items[key]; ok {
		n.val = val
		if n != m.tail {
			m.unlink(n)
			m.pushTail(n)
		}
		return
	}
	if maxCap > 0 && len(m.items) >= maxCap && m.head != nil {
		oldest := m.head
		m.unlink(oldest)
		delete(m.items, oldest.key)
		m.evictions++
	}
	n := &lruNode[V]{key: key, val: val}
	m.items[key] = n
	m.pushTail(n)
}

func (m *lruMap[V]) delete(key string) {
	if n, ok := m.items[key]; ok {
		m.unlink(n)
		delete(m.items, key)
	}
}

func (m *lruMap[V]) pruneAll(keepFn func(V) bool) {
	for cur := m.head; cur != nil; {
		next := cur.next
		if !keepFn(cur.val) {
			m.unlink(cur)
			delete(m.items, cur.key)
		}
		cur = next
	}
}

func (m *lruMap[V]) stats() DetectorMapStats {
	return DetectorMapStats{
		Size:       len(m.items),
		Evictions:  m.evictions,
		Rejections: m.rejections,
	}
}

// rateWindow tracks event counts over a fixed-duration sliding window using 1-second circular
// buckets. Memory is strictly O(windowSec) per identity and never saturates at 2,000 events.
type rateWindow struct {
	windowSec int
	buckets   []int
	lastSec   int64
	lastSeen  time.Time
	total     int
}

func newRateWindow(win time.Duration) *rateWindow {
	secs := int(win.Seconds())
	if secs < 1 {
		secs = 1
	}
	return &rateWindow{
		windowSec: secs,
		buckets:   make([]int, secs),
	}
}

func (r *rateWindow) advance(sec int64) {
	if r.lastSec == 0 {
		r.lastSec = sec
		return
	}
	delta := sec - r.lastSec
	if delta <= 0 {
		return
	}
	if delta >= int64(r.windowSec) {
		for i := range r.buckets {
			r.buckets[i] = 0
		}
		r.total = 0
		r.lastSec = sec
		return
	}
	for step := int64(1); step <= delta; step++ {
		idx := int((r.lastSec + step) % int64(r.windowSec))
		if idx < 0 {
			idx += r.windowSec
		}
		r.total -= r.buckets[idx]
		r.buckets[idx] = 0
	}
	r.lastSec = sec
}

func (r *rateWindow) add(now time.Time) (int, bool) {
	sec := now.Unix()
	if now.After(r.lastSeen) {
		r.lastSeen = now
	}
	if r.lastSec == 0 {
		r.lastSec = sec
	}
	if sec >= r.lastSec {
		r.advance(sec)
	} else if r.lastSec-sec >= int64(r.windowSec) {
		// Record is older than the retained sliding window: reject without attributing existing count.
		return r.total, false
	}
	idx := int(sec % int64(r.windowSec))
	if idx < 0 {
		idx += r.windowSec
	}
	r.buckets[idx]++
	r.total++
	return r.total, true
}

func (r *rateWindow) prune(now time.Time) int {
	if r.lastSec == 0 {
		return 0
	}
	sec := now.Unix()
	if sec > r.lastSec {
		r.advance(sec)
	}
	return r.total
}

type Engine struct {
	cfg              *config.Config
	disp             *alert.Dispatcher
	allowIPs         map[string]bool
	allowCIDRs       []*net.IPNet
	trustedLBAddrs   map[netip.Addr]bool
	trustedLBPref    []netip.Prefix
	qaAccounts       map[string]bool
	attackerIPs      map[string]bool
	plantedKeys      map[string]bool
	leakedKeys       map[string]bool
	canaryKeys       map[string]bool
	tier0Accts       map[string]bool
	sensitiveDomains []string
	campaignPatterns []*regexp.Regexp
	rogueUsers       map[string]bool
	forgedSet        map[string]bool
	maxMapSize       int

	bundleMu             sync.Mutex
	localBundle          *CompiledBundle
	localLoadedFP        string
	initialLoadErr       error
	remoteBundle         *CompiledBundle
	bundle               atomic.Pointer[CompiledBundle]
	iocReloadHook        func()
	remoteLoadOK         atomic.Bool
	remoteLastErr        string
	linesScanned         atomic.Int64
	admissionRejections  atomic.Int64
	lateRecordRejections atomic.Int64
	nextObsID            atomic.Uint64
	nowFunc              func() time.Time

	mu             sync.Mutex
	maxEventTime   time.Time
	lastIngestWall time.Time
	slash24Seen    *lruMap[*windowSet]  // prefix -> ip -> ts
	ipBindAccts    *lruMap[*windowSet]  // ip -> acct -> ts
	sprayAccts     *lruMap[*windowSet]  // ip -> cid -> ts
	mailSendAccts  *lruMap[*windowSet]  // ip -> cid -> ts
	logOffsets     *lruMap[*windowSet]  // ip/key -> offset -> ts (5m)
	logRate        *lruMap[*rateWindow] // ip/key -> 1m bucketed rate
	smtpAccts      *lruMap[*windowSet]  // ip -> cid -> ts
	smtpAuthFails  *lruMap[*rateWindow] // ip -> 5m bucketed rate
	smtpAuthUsers  *lruMap[*windowSet]  // ip -> user -> ts (1h)
	sshAuthFails   *lruMap[*rateWindow] // ip -> 5m bucketed rate
	twoFAAccts     *lruMap[*windowSet]  // ip -> cid -> ts
	keyNameAccts   *lruMap[*windowSet]  // keyname -> cid -> ts
	keyUpdTimes    *lruMap[*rateWindow] // cid -> 1m bucketed rate
	nginxUserFails *lruMap[*rateWindow] // user_id -> 5m bucketed rate
	nginx4xxTimes  *lruMap[*rateWindow] // ip -> 1m bucketed rate
	ipTactics      *lruMap[*tacticState] // ip -> distinct tactics + independent observations (15m)
	rhythmFails    *lruMap[[]time.Time]  // ip -> auth-failure timestamps (10m, capped to 32)
}

func New(cfg *config.Config, disp *alert.Dispatcher) *Engine {
	maxCap := cfg.Thresholds.MaxWindowMapEntries
	if maxCap <= 0 {
		maxCap = 10000
	}
	e := &Engine{
		cfg:            cfg,
		disp:           disp,
		allowIPs:       toSet(cfg.Allowlist.IPs),
		trustedLBAddrs: make(map[netip.Addr]bool),
		qaAccounts:     toSet(cfg.Allowlist.QAAccounts),
		attackerIPs:    toSet(cfg.IOCs.AttackerIPs),
		plantedKeys:    toSet(cfg.IOCs.PlantedKeys),
		leakedKeys:     toSet(cfg.IOCs.LeakedKeys),
		canaryKeys:     toSet(cfg.IOCs.CanaryKeys),
		tier0Accts:     toSet(cfg.IOCs.Tier0Accounts),
		rogueUsers:     toLowerSet(cfg.IOCs.RogueUsers),
		forgedSet:      toSet([]string{"1.1.1.1", "8.8.8.8", "8.8.4.4", "1.2.3.4", "127.0.0.1", "10.0.0.1", "0.0.0.0"}),
		maxMapSize:     maxCap,
		localBundle:    EmptyBundle(),
		remoteBundle:   EmptyBundle(),
		nowFunc:        time.Now,
		slash24Seen:    newLRUMap[*windowSet]("slash24_seen"),
		ipBindAccts:    newLRUMap[*windowSet]("ip_bind_accts"),
		sprayAccts:     newLRUMap[*windowSet]("spray_accts"),
		mailSendAccts:  newLRUMap[*windowSet]("mail_send_accts"),
		logOffsets:     newLRUMap[*windowSet]("log_offsets"),
		logRate:        newLRUMap[*rateWindow]("log_rate"),
		smtpAccts:      newLRUMap[*windowSet]("smtp_accts"),
		smtpAuthFails:  newLRUMap[*rateWindow]("smtp_auth_fails"),
		smtpAuthUsers:  newLRUMap[*windowSet]("smtp_auth_users"),
		sshAuthFails:   newLRUMap[*rateWindow]("ssh_auth_fails"),
		twoFAAccts:     newLRUMap[*windowSet]("twofa_accts"),
		keyNameAccts:   newLRUMap[*windowSet]("key_name_accts"),
		keyUpdTimes:    newLRUMap[*rateWindow]("key_upd_times"),
		nginxUserFails: newLRUMap[*rateWindow]("nginx_user_fails"),
		nginx4xxTimes:  newLRUMap[*rateWindow]("nginx_4xx_times"),
		ipTactics:      newLRUMap[*tacticState]("ip_tactics"),
		rhythmFails:    newLRUMap[[]time.Time]("rhythm_fails"),
	}
	for _, lb := range cfg.TrustedLBIPs {
		s := strings.TrimSpace(lb)
		if addr, err := netip.ParseAddr(s); err == nil {
			e.trustedLBAddrs[addr.Unmap()] = true
		} else if pref, err := netip.ParsePrefix(s); err == nil {
			e.trustedLBPref = append(e.trustedLBPref, pref)
		}
	}
	for _, d := range cfg.IOCs.SensitiveDomains {
		if s := strings.ToLower(strings.TrimSpace(d)); s != "" {
			e.sensitiveDomains = append(e.sensitiveDomains, s)
		}
	}
	for _, p := range cfg.IOCs.CampaignPatterns {
		if re, err := regexp.Compile(p); err == nil {
			e.campaignPatterns = append(e.campaignPatterns, re)
		}
	}
	for _, c := range cfg.Allowlist.CIDRs {
		if _, ipnet, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil {
			e.allowCIDRs = append(e.allowCIDRs, ipnet)
		}
	}
	e.bundle.Store(EmptyBundle())
	if cfg.RulesDir != "" {
		e.loadInitialRulesDir(cfg.RulesDir)
	}
	return e
}

// InitialLoadError returns any error encountered when loading cfg.RulesDir during New().
func (e *Engine) InitialLoadError() error {
	e.bundleMu.Lock()
	defer e.bundleMu.Unlock()
	return e.initialLoadErr
}

// LocalRulesStatus reports whether initial local rule loading succeeded and any error string.
func (e *Engine) LocalRulesStatus() (degraded bool, errMsg string) {
	e.bundleMu.Lock()
	defer e.bundleMu.Unlock()
	if e.initialLoadErr != nil {
		return true, e.initialLoadErr.Error()
	}
	return false, ""
}

func (e *Engine) loadInitialRulesDir(dir string) {
	// Capture fingerprint BEFORE reading so any concurrent edit triggers a hot reload.
	fp := dirFingerprint(dir)
	cb, err := LoadAndCompileDir(dir)
	if err != nil {
		e.bundleMu.Lock()
		e.initialLoadErr = err
		e.localLoadedFP = ""
		e.bundleMu.Unlock()
		e.disp.Emit(alert.Event{
			RuleID:   "WATCHER-CONFIG-ERR",
			Severity: "P1",
			Title:    "Initial Rule Bundle Load Failed (Running Degraded Without Local Custom Rules)",
			Details:  err.Error(),
			DedupKey: dir,
		})
		return
	}
	e.bundleMu.Lock()
	e.initialLoadErr = nil
	e.localBundle = cb
	e.localLoadedFP = fp
	e.bundle.Store(MergeBundles(e.localBundle, e.remoteBundle))
	e.bundleMu.Unlock()
}

func (e *Engine) SetClock(fn func() time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if fn == nil {
		e.nowFunc = time.Now
	} else {
		e.nowFunc = fn
	}
}

func (e *Engine) now() time.Time {
	e.mu.Lock()
	fn := e.nowFunc
	e.mu.Unlock()
	if fn == nil {
		return time.Now()
	}
	return fn()
}

func (e *Engine) SetIOCReloadHook(fn func()) {
	e.bundleMu.Lock()
	e.iocReloadHook = fn
	e.bundleMu.Unlock()
}

// AllAttackerIPs returns the deduplicated list of attacker IPs from config and active rule bundles.
func (e *Engine) AllAttackerIPs() []string {
	merged := make(map[string]bool, len(e.attackerIPs))
	for ip := range e.attackerIPs {
		merged[ip] = true
	}
	if b := e.bundle.Load(); b != nil {
		for ip := range b.AttackerIPs {
			merged[ip] = true
		}
	}
	out := make([]string, 0, len(merged))
	for ip := range merged {
		out = append(out, ip)
	}
	return out
}

func (e *Engine) RemoteBundleStatus() (bool, string) {
	e.bundleMu.Lock()
	lastErr := e.remoteLastErr
	e.bundleMu.Unlock()
	return e.remoteLoadOK.Load(), lastErr
}

func (e *Engine) AdmissionRejections() int64 {
	return e.admissionRejections.Load()
}

func (e *Engine) LateRecordRejections() int64 {
	return e.lateRecordRejections.Load()
}

func (e *Engine) EventTimeWatermark() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.maxEventTime
}

func (e *Engine) advanceEventWatermark(eventTime time.Time) {
	wallNow := e.now().UTC()
	e.mu.Lock()
	if eventTime.After(e.maxEventTime) {
		e.maxEventTime = eventTime
	}
	e.lastIngestWall = wallNow
	e.mu.Unlock()
}

// DetectorStats returns per-detector map size, eviction, and rejection counters.
func (e *Engine) DetectorStats() map[string]DetectorMapStats {
	e.mu.Lock()
	defer e.mu.Unlock()
	return map[string]DetectorMapStats{
		e.slash24Seen.name:    e.slash24Seen.stats(),
		e.ipBindAccts.name:    e.ipBindAccts.stats(),
		e.sprayAccts.name:     e.sprayAccts.stats(),
		e.mailSendAccts.name:  e.mailSendAccts.stats(),
		e.logOffsets.name:     e.logOffsets.stats(),
		e.logRate.name:        e.logRate.stats(),
		e.smtpAccts.name:      e.smtpAccts.stats(),
		e.smtpAuthFails.name:  e.smtpAuthFails.stats(),
		e.smtpAuthUsers.name:  e.smtpAuthUsers.stats(),
		e.sshAuthFails.name:   e.sshAuthFails.stats(),
		e.twoFAAccts.name:     e.twoFAAccts.stats(),
		e.keyNameAccts.name:   e.keyNameAccts.stats(),
		e.keyUpdTimes.name:    e.keyUpdTimes.stats(),
		e.nginxUserFails.name: e.nginxUserFails.stats(),
		e.nginx4xxTimes.name:  e.nginx4xxTimes.stats(),
		e.ipTactics.name:      e.ipTactics.stats(),
		e.rhythmFails.name:    e.rhythmFails.stats(),
	}
}

func (e *Engine) LinesScanned() int64 {
	return e.linesScanned.Load()
}

func (e *Engine) LoadedCustomRules() int {
	b := e.bundle.Load()
	if b == nil {
		return 0
	}
	return len(b.RegexRules)
}

// ReloadRulesDir validates and atomically swaps local rules.d/*.json, preserving any active remote bundle.
func (e *Engine) ReloadRulesDir(dir string) error {
	fp := dirFingerprint(dir)
	cb, err := LoadAndCompileDir(dir)
	if err != nil {
		e.disp.Emit(alert.Event{
			RuleID:   "WATCHER-CONFIG-ERR",
			Severity: "P1",
			Title:    "Rule Bundle Reload Rejected (Kept Last Known Good)",
			Details:  err.Error(),
			DedupKey: dir,
		})
		return err
	}
	e.bundleMu.Lock()
	e.initialLoadErr = nil
	e.localBundle = cb
	e.localLoadedFP = fp
	merged := MergeBundles(e.localBundle, e.remoteBundle)
	e.bundle.Store(merged)
	hook := e.iocReloadHook
	e.bundleMu.Unlock()
	if hook != nil {
		hook()
	}
	return nil
}

// UpdateRemoteBundle atomically updates the remote bundle snapshot while preserving local rules.d rules.
func (e *Engine) UpdateRemoteBundle(cb *CompiledBundle) {
	e.bundleMu.Lock()
	e.remoteBundle = cb
	merged := MergeBundles(e.localBundle, e.remoteBundle)
	e.bundle.Store(merged)
	e.remoteLoadOK.Store(true)
	e.remoteLastErr = ""
	hook := e.iocReloadHook
	e.bundleMu.Unlock()
	if hook != nil {
		hook()
	}
}

func (e *Engine) pollRemoteBundleOnce(ctx context.Context) {
	if e.cfg.BundleURL == "" {
		return
	}
	if cb, err := FetchAndCompileURL(ctx, e.cfg.BundleURL, e.cfg.BundleSHA256); err == nil {
		e.UpdateRemoteBundle(cb)
	} else {
		e.bundleMu.Lock()
		e.remoteLastErr = err.Error()
		e.bundleMu.Unlock()
		e.disp.Emit(alert.Event{
			RuleID:   "WATCHER-CONFIG-ERR",
			Severity: "P1",
			Title:    "Remote Rule Bundle Poll Failed (Kept Last Known Good)",
			Details:  err.Error(),
			DedupKey: SanitizeURL(e.cfg.BundleURL),
		})
	}
}

// StartHotReloader watches RulesDir mtime and optional BundleURL for zero-restart updates.
// If BundleURL is configured, it fetches immediately on startup before entering the poll loop.
// It compares against the fingerprint captured during initial local load so updates between
// Engine construction and StartHotReloader are never missed.
func (e *Engine) StartHotReloader(ctx context.Context) {
	if e.cfg.RulesDir == "" && e.cfg.BundleURL == "" {
		return
	}
	if e.cfg.BundleURL != "" {
		e.pollRemoteBundleOnce(ctx)
	}
	e.bundleMu.Lock()
	lastFP := e.localLoadedFP
	e.bundleMu.Unlock()

	checkLocalDir := func() {
		if e.cfg.RulesDir == "" {
			return
		}
		fp := dirFingerprint(e.cfg.RulesDir)
		if fp != lastFP {
			if err := e.ReloadRulesDir(e.cfg.RulesDir); err == nil {
				e.bundleMu.Lock()
				lastFP = e.localLoadedFP
				e.bundleMu.Unlock()
			}
		}
	}
	// Immediately reconcile any change that occurred between New() and StartHotReloader().
	checkLocalDir()

	dirTicker := time.NewTicker(5 * time.Second)
	defer dirTicker.Stop()

	var urlCh <-chan time.Time
	if e.cfg.BundleURL != "" {
		sec := e.cfg.BundlePollSeconds
		if sec < 30 {
			sec = 300
		}
		ut := time.NewTicker(time.Duration(sec) * time.Second)
		defer ut.Stop()
		urlCh = ut.C
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-dirTicker.C:
			checkLocalDir()
		case <-urlCh:
			e.pollRemoteBundleOnce(ctx)
		}
	}
}

// StartSweeper periodically evicts expired entries across all sliding-window maps to cap RAM < 50 MB.
// Detection windows expire against the event-time watermark; wall-clock inactivity (>30m) reclaims idle state.
func (e *Engine) StartSweeper(ctx context.Context) {
	tk := time.NewTicker(60 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			e.SweepPeriodic(e.now().UTC())
		}
	}
}

// SweepPeriodic expires detection windows using the event-time watermark so delayed live logs or
// historical replays are not prematurely swept by wall-clock drift. After 30 minutes of wall-clock
// inactivity, it falls back to wallNow for memory reclamation.
func (e *Engine) SweepPeriodic(wallNow time.Time) {
	e.mu.Lock()
	wm := e.maxEventTime
	lastWall := e.lastIngestWall
	e.mu.Unlock()

	ref := wallNow
	if !wm.IsZero() && (lastWall.IsZero() || wallNow.Sub(lastWall) <= 30*time.Minute) {
		ref = wm
	}
	e.SweepExpired(ref)
}

func (e *Engine) SweepExpired(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	pruneOuterLRU(e.slash24Seen, now.Add(-2*time.Minute))
	pruneOuterLRU(e.ipBindAccts, now.Add(-24*time.Hour))
	pruneOuterLRU(e.sprayAccts, now.Add(-15*time.Minute))
	pruneOuterLRU(e.mailSendAccts, now.Add(-1*time.Hour))
	pruneOuterLRU(e.logOffsets, now.Add(-5*time.Minute))
	pruneOuterLRU(e.smtpAccts, now.Add(-1*time.Hour))
	pruneOuterLRU(e.smtpAuthUsers, now.Add(-1*time.Hour))
	pruneOuterLRU(e.twoFAAccts, now.Add(-1*time.Hour))
	pruneOuterLRU(e.keyNameAccts, now.Add(-24*time.Hour))
	pruneTacticsLRU(e.ipTactics, now.Add(-15*time.Minute))
	pruneRateLRU(e.logRate, now)
	pruneRateLRU(e.smtpAuthFails, now)
	pruneRateLRU(e.sshAuthFails, now)
	pruneRateLRU(e.keyUpdTimes, now)
	pruneRateLRU(e.nginxUserFails, now)
	pruneRateLRU(e.nginx4xxTimes, now)
	pruneRhythmLRU(e.rhythmFails, now.Add(-10*time.Minute))
}

func (e *Engine) WindowMapSizes() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.slash24Seen.len() + e.ipBindAccts.len() + e.sprayAccts.len() +
		e.mailSendAccts.len() + e.logOffsets.len() + e.logRate.len() +
		e.smtpAccts.len() + e.smtpAuthFails.len() + e.smtpAuthUsers.len() +
		e.sshAuthFails.len() + e.twoFAAccts.len() + e.keyNameAccts.len() +
		e.keyUpdTimes.len() + e.nginxUserFails.len() + e.nginx4xxTimes.len() +
		e.ipTactics.len() + e.rhythmFails.len()
}

func pruneOuterLRU(store *lruMap[*windowSet], cutoff time.Time) {
	store.pruneAll(func(ws *windowSet) bool {
		ws.prune(cutoff)
		return len(ws.entries) > 0
	})
}

func pruneTacticsLRU(store *lruMap[*tacticState], cutoff time.Time) {
	store.pruneAll(func(ts *tacticState) bool {
		ts.prune(cutoff)
		return len(ts.tactics.entries) > 0
	})
}

func pruneRateLRU(store *lruMap[*rateWindow], now time.Time) {
	store.pruneAll(func(rw *rateWindow) bool {
		return rw.prune(now) > 0
	})
}

func pruneRhythmLRU(store *lruMap[[]time.Time], cutoff time.Time) {
	for cur := store.head; cur != nil; {
		next := cur.next
		keep := cur.val[:0]
		for _, t := range cur.val {
			if !t.Before(cutoff) {
				keep = append(keep, t)
			}
		}
		if len(keep) == 0 {
			store.unlink(cur)
			delete(store.items, cur.key)
		} else {
			cur.val = keep
		}
		cur = next
	}
}

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		s = strings.TrimSpace(s)
		if s != "" {
			m[s] = true
		}
	}
	return m
}

func toLowerSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			m[s] = true
		}
	}
	return m
}

func (e *Engine) isAllowlisted(ipStr string) bool {
	if e.allowIPs[ipStr] {
		return true
	}
	b := e.bundle.Load()
	if b != nil && b.AllowIPs[ipStr] {
		return true
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, n := range e.allowCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	if b != nil {
		for _, n := range b.AllowCIDRs {
			if n.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) isAttackerIP(ip string) bool {
	if e.attackerIPs[ip] {
		return true
	}
	b := e.bundle.Load()
	return b != nil && b.AttackerIPs[ip]
}

func (e *Engine) isPlantedKey(k string) bool {
	if e.plantedKeys[k] {
		return true
	}
	b := e.bundle.Load()
	return b != nil && b.PlantedKeys[k]
}

func (e *Engine) isLeakedKey(k string) bool {
	if e.leakedKeys[k] {
		return true
	}
	b := e.bundle.Load()
	return b != nil && b.LeakedKeys[k]
}

func (e *Engine) isCanaryKey(k string) bool {
	if e.canaryKeys[k] {
		return true
	}
	b := e.bundle.Load()
	return b != nil && b.CanaryKeys[k]
}

func (e *Engine) isTier0(u string) bool {
	if e.tier0Accts[u] {
		return true
	}
	b := e.bundle.Load()
	return b != nil && b.Tier0Accounts[u]
}

func (e *Engine) isSensitiveDomain(s string) bool {
	low := strings.ToLower(s)
	for _, d := range e.sensitiveDomains {
		if strings.Contains(low, d) {
			return true
		}
	}
	if b := e.bundle.Load(); b != nil {
		for _, d := range b.SensitiveDomains {
			if strings.Contains(low, d) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) matchesCampaign(s string) bool {
	for _, re := range e.campaignPatterns {
		if re.MatchString(s) {
			return true
		}
	}
	if b := e.bundle.Load(); b != nil {
		for _, re := range b.CampaignPatterns {
			if re.MatchString(s) {
				return true
			}
		}
	}
	return false
}

func (e *Engine) isRogueUser(u string) bool {
	low := strings.ToLower(strings.TrimSpace(u))
	if e.rogueUsers[low] {
		return true
	}
	if b := e.bundle.Load(); b != nil && b.RogueUsers[low] {
		return true
	}
	return false
}

// EvalCustomRules evaluates custom regex rules (including "any" rules) for logType on line.
func (e *Engine) EvalCustomRules(logType, line string) {
	e.evalCustomRegexes(strings.TrimSpace(logType), line)
}

func (e *Engine) evalCustomRegexes(logType, line string) {
	e.evalCustomRegexesWithFields(logType, line, "")
}

func (e *Engine) evalCustomRegexesWithFields(logType, line, userAgent string) []string {
	b := e.bundle.Load()
	if b == nil || len(b.RegexRules) == 0 {
		return nil
	}
	list := b.byLogType[logType]
	if list == nil {
		list = b.byLogType["any"]
	}
	if len(list) == 0 {
		return nil
	}
	if pf := b.preFilter[logType]; pf != nil {
		if !pf.MatchString(line) {
			return nil
		}
	} else if pfAny := b.preFilter["any"]; pfAny != nil && b.byLogType[logType] == nil {
		if !pfAny.MatchString(line) {
			return nil
		}
	}
	var matchedIDs []string
	for _, cr := range list {
		target := line
		if cr.Def.MatchField == "user_agent" {
			if userAgent == "" {
				continue
			}
			target = userAgent
		}
		matched := cr.Re.FindString(target)
		if matched == "" {
			continue
		}
		allOK := true
		for _, mre := range cr.MatchAll {
			if !mre.MatchString(target) {
				allOK = false
				break
			}
		}
		if !allOK {
			continue
		}
		excluded := false
		for _, ere := range cr.Exclude {
			if ere.MatchString(target) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		meta := map[string]string{
			"log_type": logType,
		}
		if cr.Def.FeedSource != "" {
			meta["feed_source"] = cr.Def.FeedSource
		}
		if cr.Def.MatchField != "" {
			meta["match_field"] = cr.Def.MatchField
		}
		dedup := cr.Def.ID
		if len(matched) > 0 {
			mTrunc := trunc(matched, 80)
			meta["matched_indicator"] = mTrunc
			if cr.Def.FeedSource != "" || cr.Def.MatchField != "" {
				dedup = cr.Def.ID + "|" + strings.ToLower(mTrunc)
			}
		}
		e.disp.Emit(alert.Event{
			RuleID:   cr.Def.ID,
			Severity: cr.Def.Severity,
			Title:    cr.Def.Title,
			Details:  fmt.Sprintf("Matched custom rule %s on %s stream (indicator=%q)", cr.Def.ID, logType, trunc(matched, 64)),
			DedupKey: dedup,
			Meta:     meta,
		})
		matchedIDs = append(matchedIDs, cr.Def.ID)
	}
	return matchedIDs
}

func (e *Engine) isTrustedLB(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if e.trustedLBAddrs[addr] {
		return true
	}
	for _, pref := range e.trustedLBPref {
		if pref.Contains(addr) {
			return true
		}
	}
	return false
}

func (e *Engine) isForgedIP(ipStr string) bool {
	if e.forgedSet[ipStr] {
		return true
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

// parseEventTime extracts an occurrence timestamp from a log line when present,
// falling back to the engine clock (ingestion time) when absent or unparseable,
// and advances the engine's event-time watermark.
func (e *Engine) parseEventTime(logType, line string) time.Time {
	fallback := e.now().UTC()
	parsed := fallback
	found := false
	switch logType {
	case "nginx_access":
		if l := strings.IndexByte(line, '['); l >= 0 {
			if r := strings.IndexByte(line[l+1:], ']'); r > 0 {
				tsStr := line[l+1 : l+1+r]
				if t, err := time.Parse("02/Jan/2006:15:04:05 -0700", tsStr); err == nil {
					parsed, found = t.UTC(), true
				}
			}
		}
	case "http_json":
		if payload := extractJSONPart(line); payload != "" {
			var tsObj struct {
				Timestamp string `json:"timestamp"`
				TS        string `json:"ts"`
				Time      string `json:"time"`
			}
			if err := json.Unmarshal([]byte(payload), &tsObj); err == nil {
				for _, cand := range []string{tsObj.Timestamp, tsObj.TS, tsObj.Time} {
					if t, ok := parseCommonTimestamp(cand, fallback); ok {
						parsed, found = t, true
						break
					}
				}
			}
		}
	case "audit_csv":
		if rec, err := csv.NewReader(strings.NewReader(line)).Read(); err == nil {
			for _, field := range rec {
				if t, ok := parseCommonTimestamp(strings.TrimSpace(field), fallback); ok {
					parsed, found = t, true
					break
				}
			}
		}
	case "audit_delim":
		// Check leading timestamp before first "|||" if present (RFC3339, SQL datetime, or syslog prefix).
		prefix := line
		if idx := strings.Index(line, "|||"); idx > 0 {
			prefix = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(prefix)
		if len(fields) > 0 {
			if t, ok := parseCommonTimestamp(fields[0], fallback); ok {
				parsed, found = t, true
			} else if len(fields) >= 2 {
				if t, ok := parseCommonTimestamp(fields[0]+" "+fields[1], fallback); ok {
					parsed, found = t, true
				}
			}
		}
		if !found && len(prefix) >= 15 {
			if t, err := time.Parse("Jan _2 15:04:05", prefix[:15]); err == nil {
				parsed, found = time.Date(fallback.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC), true
			}
		}
	case "ssh_auth", "smtp", "syslog":
		fields := strings.Fields(line)
		if len(fields) > 0 {
			if t, ok := parseCommonTimestamp(fields[0], fallback); ok {
				parsed, found = t, true
			}
		}
		if !found && len(line) >= 15 {
			if t, err := time.Parse("Jan _2 15:04:05", line[:15]); err == nil {
				parsed, found = time.Date(fallback.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, time.UTC), true
			}
		}
	}
	if found {
		e.advanceEventWatermark(parsed)
		return parsed
	}
	return fallback
}

func parseCommonTimestamp(cand string, _ time.Time) (time.Time, bool) {
	if len(cand) < 19 {
		return time.Time{}, false
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05",
	} {
		if t, err := time.Parse(layout, cand); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// ProcessHTTPJSONLine evaluates a structured JSON HTTP/API request log line.
func (e *Engine) ProcessHTTPJSONLine(line string) {
	e.linesScanned.Add(1)
	now := e.parseEventTime("http_json", line)
	if strings.Contains(line, `"event":"ip_binding_rejected"`) {
		e.evalCustomRegexes("http_json", line)
		e.processIPBindRejected(line, now)
		return
	}
	if strings.Contains(line, `"event":"api_request"`) || strings.Contains(line, `"client_ip"`) {
		e.processHTTPAPIRequest(line, now)
		return
	}
	if strings.Contains(line, "|||") {
		if cid, kname, pth, ua, ip, ok := parseAuditDelim(line); ok {
			e.evalCustomRegexesWithFields("http_json", line, ua)
			e.checkCommonIndicators("http_audit", ip, cid, kname, pth, ua, now)
			return
		}
	}
	e.evalCustomRegexes("http_json", line)
}

func (e *Engine) processHTTPAPIRequest(line string, now time.Time) {
	payload := extractJSONPart(line)
	if payload == "" {
		e.evalCustomRegexes("http_json", line)
		return
	}
	var obj struct {
		ClientIP  string          `json:"client_ip"`
		UserAgent string          `json:"user_agent"`
		Path      string          `json:"path"`
		Method    string          `json:"method"`
		Headers   json.RawMessage `json:"headers"`
		Body      json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal([]byte(payload), &obj); err != nil {
		e.evalCustomRegexes("http_json", line)
		return
	}
	e.evalCustomRegexesWithFields("http_json", line, obj.UserAgent)

	headersMap := parseHeadersRaw(obj.Headers)
	bodyStr := parseBodyRaw(obj.Body)
	cip := strings.TrimSpace(obj.ClientIP)
	e.trackSlash24(cip, now)

	// SPOOF-01: X-Forwarded-For 2nd-IP mismatch against trusted load balancer IPs
	if len(e.trustedLBAddrs) > 0 || len(e.trustedLBPref) > 0 {
		if xff, ok := getHeaderCI(headersMap, "X-Forwarded-For"); ok {
			parts := strings.Split(xff, ",")
			if len(parts) >= 2 {
				second := strings.TrimSpace(parts[1])
				if second != "" && !e.isTrustedLB(second) {
					e.disp.Emit(alert.Event{
						RuleID:   "SPOOF-01",
						Severity: "P0",
						Title:    "X-Forwarded-For IP Spoofing Detected",
						Details:  fmt.Sprintf("claimed=%s real_2nd_ip=%s path=%s ua=%s", strings.TrimSpace(parts[0]), second, stripQuery(obj.Path), trunc(obj.UserAgent, 64)),
						DedupKey: second + "|" + stripQuery(obj.Path),
					})
				}
			}
		}
	}

	// SPOOF-02: Forged or impossible client IP
	if e.isForgedIP(cip) && !e.isAllowlisted(cip) {
		e.disp.Emit(alert.Event{
			RuleID:   "SPOOF-02",
			Severity: "P0",
			Title:    "Forged / Impossible Client IP",
			Details:  fmt.Sprintf("client_ip=%s path=%s method=%s ua=%s", cip, stripQuery(obj.Path), obj.Method, trunc(obj.UserAgent, 64)),
			DedupKey: cip,
		})
	}

	// SPOOF-03: Direct origin hit bypassing expected load balancer Via header
	if e.cfg.CheckLBVia && e.cfg.ExpectedViaHeader != "" && len(headersMap) > 0 && !e.isAllowlisted(cip) {
		viaVal, _ := getHeaderCI(headersMap, "Via")
		if !strings.Contains(viaVal, e.cfg.ExpectedViaHeader) {
			e.disp.Emit(alert.Event{
				RuleID:   "SPOOF-03",
				Severity: "P0",
				Title:    "Direct Origin Hit Bypassing Load Balancer",
				Details:  fmt.Sprintf("client_ip=%s path=%s missing expected Via header %q", cip, stripQuery(obj.Path), e.cfg.ExpectedViaHeader),
				DedupKey: cip,
			})
		}
	}

	// SQLI-01 / SQLI-05
	if reSQLi.MatchString(bodyStr) || reSQLi.MatchString(obj.Path) {
		rule := "SQLI-01"
		low := strings.ToLower(bodyStr + obj.Path)
		if strings.Contains(low, "sleep(") || strings.Contains(low, "waitfor delay") || strings.Contains(low, "dbms_pipe") {
			rule = "SQLI-05"
		}
		e.disp.Emit(alert.Event{
			RuleID:   rule,
			Severity: "P0",
			Title:    "SQL Injection Payload Detected",
			Details:  fmt.Sprintf("ip=%s %s %s", cip, obj.Method, stripQuery(obj.Path)),
			DedupKey: cip + "|" + stripQuery(obj.Path),
		})
	}

	// SQLI-04
	if reBadUA.MatchString(obj.UserAgent) {
		e.disp.Emit(alert.Event{
			RuleID:   "SQLI-04",
			Severity: "P1",
			Title:    "Security Scanner User-Agent Detected",
			Details:  fmt.Sprintf("ip=%s ua=%s path=%s", cip, trunc(obj.UserAgent, 64), stripQuery(obj.Path)),
			DedupKey: cip + "|" + obj.UserAgent,
		})
	}

	// PERSIST-06: On-Behalf-Of sub-account impersonation header
	if obo, ok := getHeaderCI(headersMap, "On-Behalf-Of"); ok && obo != "" && !e.isAllowlisted(cip) {
		e.disp.Emit(alert.Event{
			RuleID:   "PERSIST-06",
			Severity: "P1",
			Title:    "On-Behalf-Of Sub-Account Header Used",
			Details:  fmt.Sprintf("ip=%s on_behalf_of=%s path=%s ua=%s", cip, trunc(obo, 64), stripQuery(obj.Path), trunc(obj.UserAgent, 64)),
			DedupKey: cip + "|" + obo,
		})
	}

	// PERSIST-07: Configured campaign / probe patterns
	if e.matchesCampaign(bodyStr) || e.matchesCampaign(obj.Path) {
		e.disp.Emit(alert.Event{
			RuleID:   "PERSIST-07",
			Severity: "P0",
			Title:    "Configured Campaign / Probe Pattern Detected",
			Details:  fmt.Sprintf("ip=%s %s %s", cip, obj.Method, stripQuery(obj.Path)),
			DedupKey: cip + "|" + stripQuery(obj.Path),
		})
	}

	// PERSIST-02 / PERSIST-03: Domain registration checks
	if strings.Contains(obj.Path, "/domains") && obj.Method == "POST" {
		if e.isSensitiveDomain(bodyStr) {
			e.disp.Emit(alert.Event{
				RuleID:   "PERSIST-02",
				Severity: "P0",
				Title:    "Sensitive / Protected Domain Added via API",
				Details:  fmt.Sprintf("ip=%s path=%s", cip, stripQuery(obj.Path)),
				DedupKey: cip + "|sensitive_domain",
			})
		} else if reProbeDomain.MatchString(bodyStr) {
			e.disp.Emit(alert.Event{
				RuleID:   "PERSIST-03",
				Severity: "P0",
				Title:    "Synthetic Probe Domain Added via API",
				Details:  fmt.Sprintf("ip=%s path=%s", cip, stripQuery(obj.Path)),
				DedupKey: cip + "|probe_domain",
			})
		}
	}

	// WEBHOOK-01: Suspicious webhook redirect
	if strings.Contains(obj.Path, "/webhooks") && (obj.Method == "POST" || obj.Method == "PUT" || obj.Method == "PATCH") {
		if reWebhookURL.MatchString(bodyStr) && !e.isAllowlisted(cip) {
			e.disp.Emit(alert.Event{
				RuleID:   "WEBHOOK-01",
				Severity: "P0",
				Title:    "Suspicious Webhook Redirect / Relay Destination",
				Details:  fmt.Sprintf("ip=%s %s %s", cip, obj.Method, stripQuery(obj.Path)),
				DedupKey: cip + "|" + stripQuery(obj.Path),
			})
		}
	}

	// EGRESS-07: Spoofed sensitive sender domain on mail send endpoint
	if strings.Contains(obj.Path, "/mail/send") && obj.Method == "POST" {
		if fm := reFromEmail.FindStringSubmatch(bodyStr); len(fm) == 2 {
			if e.isSensitiveDomain(fm[1]) && !e.isAllowlisted(cip) {
				e.disp.Emit(alert.Event{
					RuleID:   "EGRESS-07",
					Severity: "P0",
					Title:    "Spoofed Protected Sender Domain Attempt",
					Details:  fmt.Sprintf("ip=%s from_domain=%s", cip, extractDomain(fm[1])),
					DedupKey: cip + "|" + extractDomain(fm[1]),
				})
			}
		}
	}

	// IOC-01
	if e.isAttackerIP(cip) {
		e.disp.Emit(alert.Event{
			RuleID:   "IOC-01",
			Severity: "P0",
			Title:    "Known Attacker IP Seen in API Logs",
			Details:  fmt.Sprintf("ip=%s %s %s ua=%s", cip, obj.Method, stripQuery(obj.Path), trunc(obj.UserAgent, 64)),
			DedupKey: cip,
		})
	}
}

func (e *Engine) processIPBindRejected(line string, now time.Time) {
	payload := extractJSONPart(line)
	if payload == "" {
		return
	}
	var obj struct {
		Username string `json:"username"`
		APIName  string `json:"api_name"`
		ClientIP string `json:"client_ip"`
		IP       string `json:"ip"`
	}
	if err := json.Unmarshal([]byte(payload), &obj); err != nil {
		return
	}
	ip := obj.ClientIP
	if ip == "" {
		ip = obj.IP
	}
	if e.isAllowlisted(ip) || e.qaAccounts[obj.Username] {
		return
	}

	if e.isTier0(obj.Username) || e.isLeakedKey(obj.APIName) {
		e.disp.Emit(alert.Event{
			RuleID:   "IPBIND-02",
			Severity: "P1",
			Title:    "IP-Binding Rejection on Tier-0 Account or Leaked Key",
			Details:  fmt.Sprintf("ip=%s user=%s key=%s", ip, obj.Username, alert.MaskSecret(obj.APIName)),
			DedupKey: ip + "|" + obj.Username,
		})
	}

	cnt := e.trackWindowMap(e.ipBindAccts, ip, obj.Username, 24*time.Hour, now)
	if cnt >= e.cfg.Thresholds.IPBindAccountsPer24h {
		e.disp.Emit(alert.Event{
			RuleID:   "IPBIND-01",
			Severity: "P1",
			Title:    "Multi-Account IP-Binding Rejections from Unknown IP",
			Details:  fmt.Sprintf("ip=%s rejected across %d accounts in 24h (latest user=%s)", ip, cnt, obj.Username),
			DedupKey: ip,
		})
	}
}

// ProcessAuditDelimLine evaluates a pipe-delimited (`|||`) audit log line.
// Format: <account_id>|||<api_key>|||<host>|||<path>|||<user_agent>|||<client_ip>
func (e *Engine) ProcessAuditDelimLine(line string) {
	e.linesScanned.Add(1)
	if !strings.Contains(line, "|||") {
		e.evalCustomRegexes("audit_delim", line)
		return
	}
	cid, kname, pth, ua, ip, ok := parseAuditDelim(line)
	if !ok {
		e.evalCustomRegexes("audit_delim", line)
		return
	}
	e.evalCustomRegexesWithFields("audit_delim", line, ua)
	now := e.parseEventTime("audit_delim", line)
	e.checkCommonIndicators("audit_delim", ip, cid, kname, pth, ua, now)

	// PERSIST-07: Configured campaign / probe patterns
	if e.matchesCampaign(pth) {
		e.disp.Emit(alert.Event{
			RuleID:   "PERSIST-07",
			Severity: "P0",
			Title:    "Configured Campaign / Probe Pattern in Audit Stream",
			Details:  fmt.Sprintf("ip=%s cid=%s path=%s", ip, cid, stripQuery(pth)),
			DedupKey: ip + "|" + cid,
		})
	}

	// EGRESS-08 + SQLI-01/SQLI-05 on /logs endpoints
	if strings.Contains(pth, "/logs") {
		e.processLogsEndpoint(cid, kname, pth, ip, now)
		return
	}

	// EGRESS-02: /mail/send multi-account spraying
	if strings.Contains(pth, "/mail/send") && !e.isAllowlisted(ip) {
		cnt := e.trackWindowMap(e.mailSendAccts, ip, cid, 1*time.Hour, now)
		if cnt >= e.cfg.Thresholds.MailSendAccountsPer1h {
			e.disp.Emit(alert.Event{
				RuleID:   "EGRESS-02",
				Severity: "P1",
				Title:    "Multi-Account Mail Send Spraying from Unfamiliar IP",
				Details:  fmt.Sprintf("ip=%s sent mail across %d distinct accounts in 1h (latest cid=%s)", ip, cnt, cid),
				DedupKey: ip,
			})
		}
	}
}

func (e *Engine) processLogsEndpoint(cid, kname, pth, ip string, now time.Time) {
	qs := ""
	if idx := strings.IndexByte(pth, '?'); idx != -1 {
		qs = pth[idx+1:]
	}
	q, _ := url.ParseQuery(qs)

	for _, param := range []string{"subject", "email", "rcptEmail", "search", "fromaddress", "query", "filter"} {
		val := q.Get(param)
		if val == "" {
			continue
		}
		if reSQLi.MatchString(val) {
			rule := "SQLI-01"
			low := strings.ToLower(val)
			if strings.Contains(low, "sleep(") || strings.Contains(low, "waitfor delay") || strings.Contains(low, "dbms_pipe") {
				rule = "SQLI-05"
			}
			e.disp.Emit(alert.Event{
				RuleID:   rule,
				Severity: "P0",
				Title:    "SQL Injection in Logs Query Parameter",
				Details:  fmt.Sprintf("ip=%s cid=%s param=%s", ip, cid, param),
				DedupKey: ip + "|" + param,
			})
		}
	}

	if e.isAllowlisted(ip) {
		return
	}

	if limStr := q.Get("limit"); limStr != "" {
		if lim, err := strconv.Atoi(limStr); err == nil && lim >= e.cfg.Thresholds.LogsLimitAlert {
			e.disp.Emit(alert.Event{
				RuleID:   "EGRESS-08",
				Severity: "P0",
				Title:    "Mass Log Scraping (Large Page Limit)",
				Details:  fmt.Sprintf("ip=%s cid=%s limit=%d path=%s", ip, cid, lim, stripQuery(pth)),
				DedupKey: ip + "|limit",
			})
		}
	}

	if off := strings.TrimSpace(q.Get("offset")); off != "" && off != "0" {
		cntIP := e.trackWindowMap(e.logOffsets, "ip:"+ip, off, 5*time.Minute, now)
		cntKey := e.trackWindowMap(e.logOffsets, "key:"+alert.MaskSecret(kname), off, 5*time.Minute, now)
		if cntIP >= e.cfg.Thresholds.LogsOffsetsPer5m || cntKey >= e.cfg.Thresholds.LogsOffsetsPer5m {
			e.disp.Emit(alert.Event{
				RuleID:   "EGRESS-08",
				Severity: "P0",
				Title:    "Mass Paginated Log Scraping Detected",
				Details:  fmt.Sprintf("ip=%s cid=%s hit %d/%d distinct non-zero offsets in 5m (latest offset=%s)", ip, cid, cntIP, cntKey, off),
				DedupKey: ip + "|" + alert.MaskSecret(kname) + "|offset",
			})
		}
	}

	rateIP, okIP := e.trackRateSlice(e.logRate, "ip:"+ip, 1*time.Minute, now)
	rateKey, okKey := e.trackRateSlice(e.logRate, "key:"+alert.MaskSecret(kname), 1*time.Minute, now)
	maxRate := 0
	if okIP && rateIP > maxRate {
		maxRate = rateIP
	}
	if okKey && rateKey > maxRate {
		maxRate = rateKey
	}
	if maxRate >= e.cfg.Thresholds.LogsCallsPerMin {
		sev := "P1"
		if maxRate >= 50 {
			sev = "P0"
		}
		e.disp.Emit(alert.Event{
			RuleID:   "EGRESS-08",
			Severity: sev,
			Title:    "High-Velocity Log Endpoint Scraping",
			Details:  fmt.Sprintf("ip=%s cid=%s made %d log calls in 60s (threshold %d)", ip, cid, maxRate, e.cfg.Thresholds.LogsCallsPerMin),
			DedupKey: ip + "|rate",
		})
	}

	if sd, ed := q.Get("startdate"), q.Get("enddate"); sd != "" && ed != "" {
		t1, err1 := time.Parse("2006-01-02", sd[:minInt(10, len(sd))])
		t2, err2 := time.Parse("2006-01-02", ed[:minInt(10, len(ed))])
		if err1 == nil && err2 == nil {
			days := int(t2.Sub(t1).Hours() / 24)
			if days >= e.cfg.Thresholds.LogsDateSweepDays {
				e.disp.Emit(alert.Event{
					RuleID:   "EGRESS-08",
					Severity: "P1",
					Title:    "Wide Historical Log Date Sweep",
					Details:  fmt.Sprintf("ip=%s cid=%s queried %d-day span (%s to %s)", ip, cid, days, sd[:minInt(10, len(sd))], ed[:minInt(10, len(ed))]),
					DedupKey: ip + "|datesweep",
				})
			}
		}
	}
}

// ProcessAuditCSVLine evaluates a standard 16-column audit CSV row.
func (e *Engine) ProcessAuditCSVLine(line string) {
	e.linesScanned.Add(1)
	e.evalCustomRegexes("audit_csv", line)
	if strings.HasPrefix(line, "client_id,") {
		return
	}
	rec, err := csv.NewReader(strings.NewReader(line)).Read()
	if err != nil || len(rec) < 16 {
		return
	}
	now := e.parseEventTime("audit_csv", line)
	cid, user, kname := rec[0], rec[1], rec[2]
	mod, _, action, desc := rec[4], rec[5], rec[6], rec[7]
	newVal, ip, status := rec[12], rec[13], rec[15]

	e.checkCommonIndicators("audit_csv", ip, cid, kname, mod+"/"+action, "", now)

	if mod == "APIKey" && action == "UPDATE" {
		if reNumericHex.MatchString(strings.TrimSpace(kname)) || reNumericHex.MatchString(strings.TrimSpace(newVal)) {
			e.disp.Emit(alert.Event{
				RuleID:   "SQLI-02",
				Severity: "P0",
				Title:    "Encoded Data Exfiltration via APIKey Update",
				Details:  fmt.Sprintf("cid=%s user=%s ip=%s key=%s", cid, user, ip, alert.MaskSecret(kname)),
				DedupKey: cid + "|" + ip,
			})
		}
		if reSQLi.MatchString(desc) || reSQLi.MatchString(newVal) || reSQLi.MatchString(kname) {
			e.disp.Emit(alert.Event{
				RuleID:   "SQLI-01",
				Severity: "P0",
				Title:    "SQL Injection in Audit Log (APIKey UPDATE)",
				Details:  fmt.Sprintf("cid=%s user=%s ip=%s", cid, user, ip),
				DedupKey: cid + "|" + ip,
			})
		}
		if cnt, admitted := e.trackRateSlice(e.keyUpdTimes, cid, 1*time.Minute, now); admitted && cnt >= e.cfg.Thresholds.APIKeyUpdatePerMin {
			e.disp.Emit(alert.Event{
				RuleID:   "SQLI-03",
				Severity: "P0",
				Title:    "High-Velocity APIKey UPDATE Burst",
				Details:  fmt.Sprintf("cid=%s user=%s ip=%s hit %d updates in 60s", cid, user, ip, cnt),
				DedupKey: cid,
			})
		}
	}

	if mod == "Integrations" && action == "VIEW" && status == "SUCCESS" && !e.isAllowlisted(ip) {
		cnt := e.trackWindowMap(e.smtpAccts, ip, cid, 1*time.Hour, now)
		if cnt >= e.cfg.Thresholds.SMTPViewsAccountsPer1h {
			e.disp.Emit(alert.Event{
				RuleID:   "PANEL-01",
				Severity: "P0",
				Title:    "Multi-Account Credential View Pattern",
				Details:  fmt.Sprintf("ip=%s viewed integration credentials across %d accounts in 1h (latest cid=%s user=%s)", ip, cnt, cid, user),
				DedupKey: ip,
			})
		}
	}

	if strings.Contains(strings.ToLower(mod+desc), "2fa") && (action == "UPDATE" || action == "CREATE") && !e.isAllowlisted(ip) {
		cnt := e.trackWindowMap(e.twoFAAccts, ip, cid, 1*time.Hour, now)
		if cnt >= e.cfg.Thresholds.TwoFAAccountsPer1h {
			e.disp.Emit(alert.Event{
				RuleID:   "PANEL-02",
				Severity: "P0",
				Title:    "Multi-Account 2FA Takeover Pattern",
				Details:  fmt.Sprintf("ip=%s modified 2FA across %d accounts in 1h (latest cid=%s user=%s)", ip, cnt, cid, user),
				DedupKey: ip,
			})
		}
	}

	if mod == "APIKey" && action == "CREATE" && status == "SUCCESS" && kname != "" {
		cnt := e.trackWindowMap(e.keyNameAccts, alert.MaskSecret(kname), cid, 24*time.Hour, now)
		if cnt >= e.cfg.Thresholds.SameKeyNameAccountsPer24h {
			e.disp.Emit(alert.Event{
				RuleID:   "PERSIST-01",
				Severity: "P0",
				Title:    "Mass API Key Planting (Identical Key Name Across Accounts)",
				Details:  fmt.Sprintf("key=%s created across %d accounts in 24h (latest cid=%s ip=%s)", alert.MaskSecret(kname), cnt, cid, ip),
				DedupKey: alert.MaskSecret(kname),
			})
		}
	}

	if mod == "Webhook" && (action == "CREATE" || action == "UPDATE") && status == "SUCCESS" && !e.isAllowlisted(ip) {
		if reWebhookURL.MatchString(desc+" "+newVal) || e.isTier0(user) {
			e.disp.Emit(alert.Event{
				RuleID:   "WEBHOOK-01",
				Severity: "P0",
				Title:    "Suspicious / Tier-0 Webhook Added or Modified",
				Details:  fmt.Sprintf("cid=%s user=%s ip=%s action=%s", cid, user, ip, action),
				DedupKey: cid + "|" + ip,
			})
		}
	}
}

// ProcessSMTPLine inspects Postfix / Exim / MTA SMTP auth & relay log lines (SMTP-01 & SMTP-02).
func (e *Engine) ProcessSMTPLine(line string) {
	e.linesScanned.Add(1)
	e.evalCustomRegexes("smtp", line)
	now := e.parseEventTime("smtp", line)
	low := strings.ToLower(line)

	ip := ""
	if m := reIPv4.FindStringSubmatch(line); len(m) == 2 {
		ip = m[1]
	}
	user := ""
	if m := reSMTPUser.FindStringSubmatch(line); len(m) == 2 {
		user = m[1]
	}
	if ip == "" || e.isAllowlisted(ip) {
		return
	}

	if strings.Contains(low, "authentication failed") || strings.Contains(low, "auth failed") || strings.Contains(low, "535 ") {
		cnt, admitted := e.trackRateSlice(e.smtpAuthFails, ip, 5*time.Minute, now)
		thr := e.cfg.Thresholds.SMTPAuthFailsPer5m
		if thr <= 0 {
			thr = 15
		}
		if admitted && cnt >= thr {
			e.disp.Emit(alert.Event{
				RuleID:   "SMTP-01",
				Severity: "P1",
				Title:    "SMTP Authentication Brute-Force / Spray Burst",
				Details:  fmt.Sprintf("ip=%s failed %d SMTP auths in 5m (latest user=%s)", ip, cnt, user),
				DedupKey: ip,
			})
		}
		return
	}

	if user != "" {
		if e.isAttackerIP(ip) || e.isTier0(user) {
			e.disp.Emit(alert.Event{
				RuleID:   "SMTP-02",
				Severity: "P0",
				Title:    "Unauthorised SMTP Relay Login (Attacker IP or Tier-0 Account)",
				Details:  fmt.Sprintf("ip=%s user=%s", ip, user),
				DedupKey: ip + "|" + user,
			})
		}
		cnt := e.trackWindowMap(e.smtpAuthUsers, ip, user, 1*time.Hour, now)
		thr := e.cfg.Thresholds.SMTPUsersPerIPPer1h
		if thr <= 0 {
			thr = 5
		}
		if cnt >= thr {
			e.disp.Emit(alert.Event{
				RuleID:   "SMTP-02",
				Severity: "P0",
				Title:    "Multi-Account SMTP Credential Abuse from Single IP",
				Details:  fmt.Sprintf("ip=%s authenticated as %d distinct SMTP accounts in 1h (latest=%s)", ip, cnt, user),
				DedupKey: ip + "|multi",
			})
		}
	}
}

// ProcessSSHAuthLine inspects Linux /var/log/secure or /var/log/auth.log (SSH-01 & SSH-02).
func (e *Engine) ProcessSSHAuthLine(line string) {
	e.linesScanned.Add(1)
	e.evalCustomRegexes("ssh_auth", line)
	now := e.parseEventTime("ssh_auth", line)

	if m := reSSHFail.FindStringSubmatch(line); len(m) == 2 {
		ip := m[1]
		if e.isAllowlisted(ip) {
			return
		}
		cnt, admitted := e.trackRateSlice(e.sshAuthFails, ip, 5*time.Minute, now)
		thr := e.cfg.Thresholds.SSHAuthFailsPer5m
		if thr <= 0 {
			thr = 15
		}
		if admitted && cnt >= thr {
			e.disp.Emit(alert.Event{
				RuleID:   "SSH-01",
				Severity: "P1",
				Title:    "Linux SSH Brute-Force / Password Spray Detected",
				Details:  fmt.Sprintf("ip=%s generated %d failed SSH logins in 5m", ip, cnt),
				DedupKey: ip,
			})
			e.recordTactic(ip, "ssh_bruteforce", now)
		}
		e.recordAuthFailureRhythm(ip, "ssh_auth", now)
		return
	}

	if m := reSSHAccept.FindStringSubmatch(line); len(m) == 3 {
		user, ip := m[1], m[2]
		if e.isRogueUser(user) || e.isAttackerIP(ip) {
			e.disp.Emit(alert.Event{
				RuleID:   "SSH-02",
				Severity: "P0",
				Title:    "Rogue / Attacker SSH Login Accepted on Linux Host",
				Details:  fmt.Sprintf("user=%s ip=%s", user, ip),
				DedupKey: user + "|" + ip,
			})
		}
	}
}

func (e *Engine) checkCommonIndicators(src, ip, cid, kname, pth, ua string, now time.Time) {
	safePath := stripQuery(pth)

	if e.isCanaryKey(kname) {
		maskedKey := alert.MaskSecret(kname)
		e.disp.Emit(alert.Event{
			RuleID:     "CANARY-01",
			Severity:   "P0",
			Verdict:    "CONFIRMED_HOSTILE",
			Confidence: 100,
			Title:      "Honeypot Canary API Key Touched (" + src + ")",
			Details:    fmt.Sprintf("canary=%s cid=%s ip=%s path=%s ua=%s", maskedKey, cid, ip, safePath, trunc(ua, 64)),
			DedupKey:   maskedKey + "|" + ip,
		})
	}
	if e.isForgedIP(ip) && !e.isAllowlisted(ip) {
		e.disp.Emit(alert.Event{
			RuleID:   "SPOOF-02",
			Severity: "P0",
			Title:    "Forged / Impossible IP in " + src,
			Details:  fmt.Sprintf("ip=%s cid=%s path=%s", ip, cid, safePath),
			DedupKey: ip,
		})
	}
	if e.isAttackerIP(ip) {
		e.disp.Emit(alert.Event{
			RuleID:   "IOC-01",
			Severity: "P0",
			Title:    "Known Attacker IP Activity (" + src + ")",
			Details:  fmt.Sprintf("ip=%s cid=%s path=%s", ip, cid, safePath),
			DedupKey: ip,
		})
	}
	if e.isPlantedKey(kname) {
		maskedKey := alert.MaskSecret(kname)
		e.disp.Emit(alert.Event{
			RuleID:   "IOC-02",
			Severity: "P0",
			Title:    "Attacker-Planted API Key Used (" + src + ")",
			Details:  fmt.Sprintf("key=%s cid=%s ip=%s path=%s", maskedKey, cid, ip, safePath),
			DedupKey: maskedKey + "|" + ip,
		})
	}
	if e.isLeakedKey(kname) && !e.isAllowlisted(ip) {
		maskedKey := alert.MaskSecret(kname)
		e.disp.Emit(alert.Event{
			RuleID:   "IOC-03",
			Severity: "P0",
			Title:    "Leaked Internal Key Used from Non-Allowlisted IP",
			Details:  fmt.Sprintf("key=%s cid=%s ip=%s path=%s", maskedKey, cid, ip, safePath),
			DedupKey: maskedKey + "|" + ip,
		})
	}
	if ua != "" && reBadUA.MatchString(ua) {
		e.disp.Emit(alert.Event{
			RuleID:   "SQLI-04",
			Severity: "P1",
			Title:    "Scanner User-Agent (" + src + ")",
			Details:  fmt.Sprintf("ip=%s ua=%s cid=%s path=%s", ip, trunc(ua, 64), cid, safePath),
			DedupKey: ip + "|" + ua,
		})
	}
	if !e.isAllowlisted(ip) && cid != "" {
		cnt := e.trackWindowMap(e.sprayAccts, ip, cid, 10*time.Minute, now)
		if cnt >= e.cfg.Thresholds.SprayAccountsPer10m {
			sev := "P1"
			if cnt >= 20 {
				sev = "P0"
			}
			e.disp.Emit(alert.Event{
				RuleID:   "SPRAY-01",
				Severity: sev,
				Title:    "Cross-Account API Key Spraying",
				Details:  fmt.Sprintf("ip=%s touched %d distinct accounts in 10m (latest cid=%s)", ip, cnt, cid),
				DedupKey: ip,
			})
		}
	}
}

func (e *Engine) trackSlash24(ip string, now time.Time) {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return
	}
	prefix := parts[0] + "." + parts[1] + "." + parts[2]
	cnt := e.trackWindowMap(e.slash24Seen, prefix, ip, 1*time.Minute, now)
	if cnt >= e.cfg.Thresholds.Slash24BurstIPsPerMin {
		e.disp.Emit(alert.Event{
			RuleID:   "SPOOF-04",
			Severity: "P0",
			Title:    "Synthetic /24 IP Burst Detected",
			Details:  fmt.Sprintf("subnet=%s.0/24 generated %d distinct IPs in 60s", prefix, cnt),
			DedupKey: prefix,
		})
	}
}

func (e *Engine) trackWindowMap(store *lruMap[*windowSet], outer, inner string, win time.Duration, now time.Time) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	ws, ok := store.get(outer)
	if !ok {
		ws = newWindowSet()
		store.put(outer, ws, e.maxMapSize)
	}
	ws.prune(now.Add(-win))
	ws.touch(inner, now)
	return len(ws.entries)
}

func (e *Engine) trackRateSlice(store *lruMap[*rateWindow], key string, win time.Duration, now time.Time) (int, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rw, ok := store.get(key)
	if !ok {
		rw = newRateWindow(win)
		store.put(key, rw, e.maxMapSize)
	}
	cnt, admitted := rw.add(now)
	if !admitted {
		store.rejections++
		e.lateRecordRejections.Add(1)
	}
	return cnt, admitted
}

// parseAuditDelim extracts (<digits>|||<key>|||<host>|||<path>|||<ua>|||<ip>) without regex allocation.
func parseAuditDelim(line string) (cid, kname, pth, ua, ip string, ok bool) {
	i1 := strings.Index(line, "|||")
	if i1 <= 0 {
		return "", "", "", "", "", false
	}
	start := i1
	for start > 0 && line[start-1] >= '0' && line[start-1] <= '9' {
		start--
	}
	if start == i1 {
		return "", "", "", "", "", false
	}
	cid = line[start:i1]

	rest := line[i1+3:]
	i2 := strings.Index(rest, "|||")
	if i2 < 0 {
		return "", "", "", "", "", false
	}
	kname = rest[:i2]
	if strings.IndexByte(kname, '|') >= 0 {
		return "", "", "", "", "", false
	}

	rest = rest[i2+3:]
	i3 := strings.Index(rest, "|||")
	if i3 < 0 {
		return "", "", "", "", "", false
	}
	if strings.IndexByte(rest[:i3], '|') >= 0 {
		return "", "", "", "", "", false
	}

	rest = rest[i3+3:]
	i4 := strings.Index(rest, "|||")
	if i4 < 0 {
		return "", "", "", "", "", false
	}
	pth = rest[:i4]
	if strings.IndexByte(pth, '|') >= 0 {
		return "", "", "", "", "", false
	}

	rest = rest[i4+3:]
	i5 := strings.Index(rest, "|||")
	if i5 < 0 {
		return "", "", "", "", "", false
	}
	ua = rest[:i5]
	if strings.IndexByte(ua, '|') >= 0 {
		return "", "", "", "", "", false
	}

	rest = rest[i5+3:]
	end := 0
	for end < len(rest) {
		c := rest[end]
		if c == '|' || c == '"' || c == '}' || c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			break
		}
		end++
	}
	if end == 0 {
		return "", "", "", "", "", false
	}
	return cid, kname, pth, ua, rest[:end], true
}

func extractJSONPart(line string) string {
	idx := strings.IndexByte(line, '{')
	if idx == -1 {
		return ""
	}
	return line[idx:]
}

func parseHeadersRaw(raw json.RawMessage) map[string]string {
	out := make(map[string]string)
	if len(raw) == 0 || string(raw) == "null" {
		return out
	}
	// Case 1: JSON object {"X-Forwarded-For": "..."}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil && obj != nil {
		for k, v := range obj {
			out[strings.ToLower(k)] = fmt.Sprint(v)
		}
		return out
	}
	// Case 2: String-encoded JSON headers "{\"X-Forwarded-For\":\"...\"}"
	var s string
	if err := json.Unmarshal(raw, &s); err == nil && s != "" {
		if err := json.Unmarshal([]byte(s), &obj); err == nil && obj != nil {
			for k, v := range obj {
				out[strings.ToLower(k)] = fmt.Sprint(v)
			}
			return out
		}
		// Fallback for truncated header JSON strings
		for _, k := range []string{"X-Forwarded-For", "Via", "On-Behalf-Of"} {
			if v, ok := extractHeaderVal(s, k); ok {
				out[strings.ToLower(k)] = v
			}
		}
	}
	return out
}

func parseBodyRaw(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return string(raw)
}

func getHeaderCI(h map[string]string, key string) (string, bool) {
	v, ok := h[strings.ToLower(key)]
	return v, ok
}

func extractHeaderVal(headersJSON, key string) (string, bool) {
	needle := `"` + key + `":"`
	idx := strings.Index(headersJSON, needle)
	if idx == -1 {
		return "", false
	}
	start := idx + len(needle)
	rest := headersJSON[start:]
	end := len(rest)
	if i := strings.IndexByte(rest, '"'); i != -1 && i < end {
		end = i
	}
	if i := strings.Index(rest, "...[truncated]"); i != -1 && i < end {
		end = i
	}
	return rest[:end], true
}

func stripQuery(pth string) string {
	if idx := strings.IndexByte(pth, '?'); idx != -1 {
		return pth[:idx]
	}
	return pth
}

func extractDomain(email string) string {
	if idx := strings.LastIndexByte(email, '@'); idx != -1 && idx+1 < len(email) {
		return strings.ToLower(strings.TrimSpace(email[idx+1:]))
	}
	return "unknown"
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
