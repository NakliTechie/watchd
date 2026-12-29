package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultAndEmptyLoad(t *testing.T) {
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load empty path failed: %v", err)
	}
	if cfg.Thresholds.MaxWindowMapEntries != 10000 {
		t.Fatalf("expected MaxWindowMapEntries=10000, got %d", cfg.Thresholds.MaxWindowMapEntries)
	}
	if len(cfg.TrustedLBIPs) != 0 {
		t.Fatalf("expected empty default TrustedLBIPs, got %v", cfg.TrustedLBIPs)
	}
}

func TestLoadJSONAndAttackerIPsFile(t *testing.T) {
	dir := t.TempDir()
	ipsFile := filepath.Join(dir, "ips.csv")
	ipsData := "# comment line\nip,note\n198.51.100.1,scanner\n203.0.113.5\n\nip_address\n192.0.2.9,probe\n"
	if err := os.WriteFile(ipsFile, []byte(ipsData), 0644); err != nil {
		t.Fatal(err)
	}

	cfgFile := filepath.Join(dir, "config.json")
	cfgJSON := `{
		"hostname": "prod-edge-01",
		"trusted_lb_ips": ["203.0.113.10"],
		"alert": {
			"slack_webhook_url": "https://hooks.example.test/abc",
			"min_severity": "P0"
		},
		"iocs": {
			"attacker_ips_file": "` + ipsFile + `",
			"attacker_ips": ["198.51.100.99"]
		}
	}`
	if err := os.WriteFile(cfgFile, []byte(cfgJSON), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgFile)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.HostName != "prod-edge-01" {
		t.Fatalf("expected hostname prod-edge-01, got %q", cfg.HostName)
	}
	if cfg.Alert.Sinks.Slack.WebhookURL != "https://hooks.example.test/abc" {
		t.Fatalf("expected slack_webhook_url fallback mapped, got %q", cfg.Alert.Sinks.Slack.WebhookURL)
	}
	if len(cfg.IOCs.AttackerIPs) != 4 {
		t.Fatalf("expected 4 attacker IPs (1 inline + 3 file), got %d: %v", len(cfg.IOCs.AttackerIPs), cfg.IOCs.AttackerIPs)
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatalf("expected error for missing config file")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(bad, []byte("{not valid json"), 0644)
	if _, err := Load(bad); err == nil {
		t.Fatalf("expected error for malformed JSON")
	}
	unk := filepath.Join(t.TempDir(), "unknown.json")
	_ = os.WriteFile(unk, []byte(`{"unknown_field": true}`), 0644)
	if _, err := Load(unk); err == nil {
		t.Fatalf("expected error for unknown JSON field")
	}
	badType := filepath.Join(t.TempDir(), "badtype.json")
	_ = os.WriteFile(badType, []byte(`{"log_inputs":[{"path":"/tmp/x","type":"bogus"}]}`), 0644)
	if _, err := Load(badType); err == nil {
		t.Fatalf("expected error for unknown log_inputs type")
	}
}
