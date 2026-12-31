package alert

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/atrium-solutions/watchd/internal/config"
)

func httpClient() *http.Client {
	return &http.Client{Timeout: 5 * time.Second}
}

// enrichVerdict attaches a structured verdict, confidence score, evidentiary class, and 1-line action hint to every alert.
// Severity, confidence, and evidentiary classification are kept independent: unclassified or heuristic
// P0 rules default to SUSPICIOUS_VERIFY rather than CONFIRMED_HOSTILE.
func enrichVerdict(ev *Event) {
	if ev.Verdict != "" && ev.Confidence > 0 && ev.EvidenceClass != "" && ev.ActionHint != "" {
		return
	}
	id := ev.RuleID
	switch {
	case id == "CANARY-01":
		setIfEmpty(ev, "CONFIRMED_HOSTILE", 100, "CONFIRMED", "Honeypot canary key touched — guaranteed credential/DB leak. Block source IP and audit DB immediately.")
	case strings.HasPrefix(id, "SPOOF-"):
		setIfEmpty(ev, "CONFIRMED_HOSTILE", 99, "CONFIRMED", "Active IP spoofing or load-balancer bypass. Verify X-Forwarded-For overwrite and firewall origin hosts.")
	case strings.HasPrefix(id, "SQLI-"):
		setIfEmpty(ev, "CONFIRMED_HOSTILE", 98, "CONFIRMED", "SQL injection payload detected. Block source IP and inspect API endpoint and database logs immediately.")
	case id == "HOST-04" || id == "HOST-05" || id == "HOST-06" || id == "HOST-07" || id == "HOST-08" || id == "HOST-23" || id == "HOST-28" || id == "HOST-36":
		setIfEmpty(ev, "CONFIRMED_HOSTILE", 97, "CONFIRMED", "High-confidence host compromise, persistence, or IOC indicator detected. Snapshot host and investigate immediately.")
	case id == "WATCHD-TAMPER":
		setIfEmpty(ev, "CONFIRMED_HOSTILE", 95, "CONFIRMED", "Watcher tampering or unexpected shutdown detected. Verify host access and maintenance status immediately.")
	case strings.HasPrefix(id, "IOC-") || id == "PERSIST-01" || id == "PERSIST-02" || id == "PERSIST-03" || id == "PERSIST-07" || id == "EGRESS-07":
		setIfEmpty(ev, "CONFIRMED_HOSTILE", 97, "CONFIRMED", "Known attacker IOC or persistence/phishing indicator. Block IP, revoke key/domain, and check recent audit logs.")
	case id == "WEBHOOK-01":
		setIfEmpty(ev, "CONFIRMED_HOSTILE", 92, "CONFIRMED", "Suspicious webhook redirect detected. Verify destination URL with account owner and revert if unauthorised.")
	case id == "SMTP-02" || id == "SSH-02":
		setIfEmpty(ev, "CONFIRMED_HOSTILE", 95, "CONFIRMED", "Unauthorised SMTP/SSH login on sensitive account or from attacker IP. Reset credentials and terminate active session.")
	case id == "EGRESS-08" || id == "PANEL-01" || id == "PANEL-02" || id == "DB-01" || id == "DB-02" || id == "DB-03" || id == "DB-04" || id == "DB-05" || id == "HOST-01" || id == "HOST-02" || id == "HOST-03":
		conf := 80
		if ev.Severity == "P0" {
			conf = 85
		}
		setIfEmpty(ev, "SUSPICIOUS_VERIFY", conf, "ANOMALY", "Confirm with Ops/DBA whether this is a legitimate bulk job or maintenance activity; if not, block IP and rotate credentials.")
	case id == "HOST-37":
		setIfEmpty(ev, "SUSPICIOUS_VERIFY", 60, "HEURISTIC", "Passive BPF LSM file_open observation from a recon/offensive tool; corroborate with process execution or FIM before containment.")
	case id == "TEST-ALERT":
		setIfEmpty(ev, "INFO", 100, "INFO", "Synthetic CLI test alert — no action required.")
	default:
		if ev.Severity == "P0" {
			setIfEmpty(ev, "SUSPICIOUS_VERIFY", 82, "HEURISTIC", "High-severity heuristic detection. Verify process/source legitimacy before automated blocking.")
		} else if ev.Severity == "P1" {
			setIfEmpty(ev, "SUSPICIOUS_VERIFY", 75, "HEURISTIC", "Verify if this activity belongs to a legitimate job or administrator; allowlist if benign, otherwise block.")
		} else {
			setIfEmpty(ev, "INFO", 50, "INFO", "Low-priority informational event — review in daily digest.")
		}
	}
}

func setIfEmpty(ev *Event, verdict string, conf int, evidenceClass, hint string) {
	if ev.Verdict == "" {
		ev.Verdict = verdict
	}
	if ev.Confidence == 0 {
		ev.Confidence = conf
	}
	if ev.EvidenceClass == "" {
		ev.EvidenceClass = evidenceClass
	}
	if ev.ActionHint == "" {
		ev.ActionHint = hint
	}
}

func verdictBadge(ev Event) string {
	switch ev.Verdict {
	case "CONFIRMED_HOSTILE":
		return fmt.Sprintf("RED — CONFIRMED HOSTILE (%d%%)", ev.Confidence)
	case "SUSPICIOUS_VERIFY":
		return fmt.Sprintf("YELLOW — SUSPICIOUS / VERIFY (%d%%)", ev.Confidence)
	default:
		return fmt.Sprintf("INFO (%d%%)", ev.Confidence)
	}
}

// --- 1. Slack / Generic Webhook Sink ---

type SlackSink struct {
	cfg    config.SlackSinkCfg
	client *http.Client
}

func NewSlackSink(cfg config.SlackSinkCfg) *SlackSink {
	return &SlackSink{cfg: cfg, client: httpClient()}
}

func (s *SlackSink) Name() string { return "slack" }

func (s *SlackSink) Send(ctx context.Context, ev Event) error {
	emoji := ":red_circle:"
	if ev.Verdict == "SUSPICIOUS_VERIFY" {
		emoji = ":large_yellow_circle:"
	} else if ev.Verdict == "INFO" {
		emoji = ":information_source:"
	}
	text := fmt.Sprintf("%s *%s* | *[%s] %s — %s*\n*Host:* `%s` | *Time:* `%s`\n*Details:* %s\n*Next Step:* %s",
		emoji, verdictBadge(ev), ev.Severity, ev.RuleID, ev.Title, ev.Host, ev.Timestamp, ev.Details, ev.ActionHint)
	payload, _ := json.Marshal(map[string]string{"text": text})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.WebhookURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return doOK(s.client, req)
}

// --- 2. Email Sink (Direct SMTP or HTTP Email API) ---

type EmailSink struct {
	cfg    config.EmailSinkCfg
	client *http.Client
}

func NewEmailSink(cfg config.EmailSinkCfg) *EmailSink {
	return &EmailSink{cfg: cfg, client: httpClient()}
}

func (s *EmailSink) Name() string { return "email" }

func (s *EmailSink) Send(ctx context.Context, ev Event) error {
	subj := fmt.Sprintf("[%s | %s] %s on %s — %s", ev.Severity, ev.Verdict, ev.RuleID, ev.Host, ev.Title)
	body := fmt.Sprintf("Verdict: %s\nHost: %s\nTime: %s\nRule: %s (%s)\nTitle: %s\nDetails: %s\nNext Step: %s\n",
		verdictBadge(ev), ev.Host, ev.Timestamp, ev.RuleID, ev.Severity, ev.Title, ev.Details, ev.ActionHint)

	if strings.EqualFold(s.cfg.Mode, "smtp") || (s.cfg.Endpoint == "" && s.cfg.SMTPHost != "") {
		port := s.cfg.SMTPPort
		if port == 0 {
			port = 587
		}
		addr := fmt.Sprintf("%s:%d", s.cfg.SMTPHost, port)
		from := s.cfg.From
		if from == "" {
			from = "watchd@localhost"
		}
		msg := []byte("From: " + from + "\r\nTo: " + strings.Join(s.cfg.To, ",") + "\r\nSubject: " + subj + "\r\n\r\n" + body)
		var auth smtp.Auth
		if s.cfg.SMTPUser != "" {
			pass := os.Getenv(s.cfg.SMTPPassEnv)
			auth = smtp.PlainAuth("", s.cfg.SMTPUser, pass, s.cfg.SMTPHost)
		}
		return sendSMTPContext(ctx, addr, s.cfg.SMTPHost, auth, from, s.cfg.To, msg)
	}

	// Generic HTTP Email API (SendGrid / standard JSON email API format)
	toObjs := make([]map[string]string, 0, len(s.cfg.To))
	for _, r := range s.cfg.To {
		toObjs = append(toObjs, map[string]string{"email": r})
	}
	from := s.cfg.From
	if from == "" {
		from = "watchd@localhost"
	}
	payload, _ := json.Marshal(map[string]any{
		"from":             map[string]string{"email": from, "name": "watchd"},
		"subject":          subj,
		"content":          []map[string]string{{"type": "text", "value": body}},
		"personalizations": []map[string]any{{"to": toObjs}},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if key := os.Getenv(s.cfg.APIKeyEnv); key != "" {
		req.Header.Set("api_key", key)
		req.Header.Set("Authorization", "Bearer "+key)
	}
	return doOK(s.client, req)
}

// --- 3. SMS Sink (HTTP POST — P0 emergencies) ---

type SMSSink struct {
	cfg    config.SMSSinkCfg
	client *http.Client
}

func NewSMSSink(cfg config.SMSSinkCfg) *SMSSink {
	return &SMSSink{cfg: cfg, client: httpClient()}
}

func (s *SMSSink) Name() string { return "sms" }

func (s *SMSSink) Send(ctx context.Context, ev Event) error {
	msg := fmt.Sprintf("[%s %d%% %s] %s on %s: %s — %s", ev.Severity, ev.Confidence, ev.Verdict, ev.RuleID, ev.Host, ev.Title, ev.Details)
	if len(msg) > 300 {
		msg = msg[:300]
	}
	payload, _ := json.Marshal(map[string]any{
		"to":      s.cfg.To,
		"message": msg,
		"rule_id": ev.RuleID,
		"host":    ev.Host,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if key := os.Getenv(s.cfg.APIKeyEnv); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	return doOK(s.client, req)
}

// --- 4. GCP Sink (Pub/Sub via GCE Metadata Token + Cloud Logging JSON) ---

type GCPSink struct {
	cfg    config.GCPSinkCfg
	client *http.Client
}

func NewGCPSink(cfg config.GCPSinkCfg) *GCPSink {
	return &GCPSink{cfg: cfg, client: httpClient()}
}

func (s *GCPSink) Name() string { return "gcp" }

func (s *GCPSink) Send(ctx context.Context, ev Event) error {
	if s.cfg.CloudLoggingStdout {
		gcpSev := "WARNING"
		if ev.Severity == "P0" {
			gcpSev = "CRITICAL"
		} else if ev.Severity == "P2" {
			gcpSev = "NOTICE"
		}
		entry, _ := json.Marshal(map[string]any{
			"severity": gcpSev,
			"message":  fmt.Sprintf("[%s] %s — %s: %s", ev.Severity, ev.RuleID, ev.Title, ev.Details),
			"watcher":  ev,
		})
		fmt.Println(string(entry))
	}
	if s.cfg.PubSubTopicURL == "" {
		return nil
	}
	raw, _ := json.Marshal(ev)
	body, _ := json.Marshal(map[string]any{
		"messages": []map[string]any{
			{
				"data": base64.StdEncoding.EncodeToString(raw),
				"attributes": map[string]string{
					"severity": ev.Severity,
					"rule_id":  ev.RuleID,
					"host":     ev.Host,
				},
			},
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.PubSubTopicURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.cfg.UseGCEMetadataToken {
		if tok, err := s.fetchGCEMetadataToken(ctx); err == nil && tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}
	return doOK(s.client, req)
}

func (s *GCPSink) fetchGCEMetadataToken(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil {
		return "", err
	}
	return tok.AccessToken, nil
}

// --- 5. AWS SNS Sink (Pure Go Stdlib SigV4) ---

type AWSSink struct {
	cfg    config.AWSSinkCfg
	client *http.Client
}

func NewAWSSink(cfg config.AWSSinkCfg) *AWSSink {
	return &AWSSink{cfg: cfg, client: httpClient()}
}

func (s *AWSSink) Name() string { return "aws" }

func (s *AWSSink) Send(ctx context.Context, ev Event) error {
	ak := os.Getenv(s.cfg.AccessKeyEnv)
	sk := os.Getenv(s.cfg.SecretKeyEnv)
	if ak == "" {
		ak = os.Getenv("AWS_ACCESS_KEY_ID")
	}
	if sk == "" {
		sk = os.Getenv("AWS_SECRET_ACCESS_KEY")
	}
	if ak == "" || sk == "" {
		return fmt.Errorf("aws credentials not set in env")
	}

	host := fmt.Sprintf("sns.%s.amazonaws.com", s.cfg.Region)
	endpoint := "https://" + host + "/"
	rawMsg, _ := json.Marshal(ev)
	form := url.Values{}
	form.Set("Action", "Publish")
	form.Set("Version", "2010-03-31")
	form.Set("TopicArn", s.cfg.SNSTopicARN)
	form.Set("Subject", fmt.Sprintf("[%s] %s on %s", ev.Severity, ev.RuleID, ev.Host))
	form.Set("Message", string(rawMsg))
	payload := form.Encode()

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := sha256Hex(payload)

	canonicalHeaders := fmt.Sprintf("content-type:application/x-www-form-urlencoded\nhost:%s\nx-amz-date:%s\n", host, amzDate)
	signedHeaders := "content-type;host;x-amz-date"
	canonicalReq := fmt.Sprintf("POST\n/\n\n%s\n%s\n%s", canonicalHeaders, signedHeaders, payloadHash)
	credScope := fmt.Sprintf("%s/%s/sns/aws4_request", dateStamp, s.cfg.Region)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, credScope, sha256Hex(canonicalReq))

	kDate := hmacSHA256([]byte("AWS4"+sk), dateStamp)
	kRegion := hmacSHA256(kDate, s.cfg.Region)
	kService := hmacSHA256(kRegion, "sns")
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHdr := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", ak, credScope, signedHeaders, sig)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("Authorization", authHdr)
	return doOK(s.client, req)
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func sendSMTPContext(ctx context.Context, addr, host string, auth smtp.Auth, from string, to []string, msg []byte) error {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(6 * time.Second)
	}
	_ = conn.SetDeadline(deadline)

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	defer c.Close()

	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if auth != nil {
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, rcpt := range to {
		if err := c.Rcpt(rcpt); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	// Once DATA closure succeeds, the SMTP server has accepted the message for delivery.
	// Best-effort QUIT without returning transport errors so accepted emails are never retried/duplicated.
	_ = c.Quit()
	return nil
}

func doOK(c *http.Client, req *http.Request) error {
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("sink http %d", resp.StatusCode)
	}
	return nil
}
