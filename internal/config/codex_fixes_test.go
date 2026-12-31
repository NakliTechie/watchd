package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadRejectsTrailingJSON(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "trailing.json")
	if err := os.WriteFile(p, []byte(`{"hostname":"a"}{"hostname":"b"}`), 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatalf("expected error for trailing JSON object, got nil")
	}
}

func TestValidateRejectsMalformedExpressionsAndRoutes(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"bad_campaign_regex", func(c *Config) { c.IOCs.CampaignPatterns = []string{"[unclosed"} }},
		{"bad_cidr", func(c *Config) { c.Allowlist.CIDRs = []string{"not-a-cidr"} }},
		{"bad_allow_ip", func(c *Config) { c.Allowlist.IPs = []string{"999.999.999.999"} }},
		{"bad_trusted_lb", func(c *Config) { c.TrustedLBIPs = []string{"not-an-ip"} }},
		{"bad_route_sev", func(c *Config) { c.Alert.Routes = map[string][]string{"P9": {"slack"}} }},
		{"bad_route_sink", func(c *Config) { c.Alert.Routes = map[string][]string{"P0": {"nonexistent_sink"}} }},
		{"bad_log_type", func(c *Config) { c.LogInputs = []LogInput{{Path: "/tmp/a", Type: "ssh_aut"}} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			tc.mutate(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected Validate() error for %s, got nil", tc.name)
			}
		})
	}
}
