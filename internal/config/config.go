package config

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strings"
)

type Config struct {
	HostName          string         `json:"hostname"`
	PIDFile           string         `json:"pid_file"`
	StatusFile        string         `json:"status_file"`
	RulesDir          string         `json:"rules_dir"`
	BundleURL         string         `json:"bundle_url"`
	BundleSHA256      string         `json:"bundle_sha256"`
	BundlePollSeconds int            `json:"bundle_poll_seconds"`
	TrustedLBIPs      []string       `json:"trusted_lb_ips"`
	CheckLBVia        bool           `json:"check_lb_via"`
	ExpectedViaHeader string         `json:"expected_via_header"`
	LogInputs         []LogInput     `json:"log_inputs"`
	Alert             AlertConfig    `json:"alert"`
	Allowlist         AllowlistCfg   `json:"allowlist"`
	IOCs              IOCConfig      `json:"iocs"`
	Thresholds        ThresholdsCfg  `json:"thresholds"`
	DBMonitor         DBMonitorCfg   `json:"db_monitor"`
	HostMonitor       HostMonitorCfg `json:"host_monitor"`
	SelfDefense       SelfDefenseCfg `json:"self_defense"`
}

type SelfDefenseCfg struct {
	HeartbeatURL             string `json:"heartbeat_url"`
	HeartbeatMethod          string `json:"heartbeat_method"` // "POST" (default, JSON payload) or "GET" (ping URL)
	HeartbeatIntervalSeconds int    `json:"heartbeat_interval_seconds"`
	HeartbeatBearerEnv       string `json:"heartbeat_bearer_env"`
	AlertOnShutdown          bool   `json:"alert_on_shutdown"`
	MaintenanceTokenEnv      string `json:"maintenance_token_env"`
	MaintenanceFile          string `json:"maintenance_file"`
	MaintenanceMaxMinutes    int    `json:"maintenance_max_minutes"`
	WatchConfigIntegrity     bool   `json:"watch_config_integrity"`
}

type LogInput struct {
	Path string `json:"path"`
	Type string `json:"type"` // "http_json", "audit_delim", "audit_csv", "mysql_slow", "smtp", "ssh_auth"
}

type AlertConfig struct {
	SlackWebhookURL string              `json:"slack_webhook_url"`
	AlertLogFile    string              `json:"alert_log_file"`
	CooldownSeconds int                 `json:"cooldown_seconds"`
	MinSeverity     string              `json:"min_severity"` // "P0", "P1", "P2"
	Silent          bool                `json:"silent"`
	QueueSize       int                 `json:"queue_size"`
	Routes          map[string][]string `json:"routes"`
	Sinks           AlertSinksCfg       `json:"sinks"`
}

type AlertSinksCfg struct {
	Slack SlackSinkCfg `json:"slack"`
	Email EmailSinkCfg `json:"email"`
	SMS   SMSSinkCfg   `json:"sms"`
	GCP   GCPSinkCfg   `json:"gcp"`
	AWS   AWSSinkCfg   `json:"aws"`
	Ward  WardSinkCfg  `json:"ward"`
}

type WardSinkCfg struct {
	SignalsFile    string `json:"signals_file"`
	WebhookURL     string `json:"webhook_url"`
	BearerTokenEnv string `json:"bearer_token_env"`
}

type SlackSinkCfg struct {
	WebhookURL string `json:"webhook_url"`
}

type EmailSinkCfg struct {
	Mode        string   `json:"mode"` // "smtp" or "http_api"
	Endpoint    string   `json:"endpoint"`
	APIKeyEnv   string   `json:"api_key_env"`
	SMTPHost    string   `json:"smtp_host"`
	SMTPPort    int      `json:"smtp_port"`
	SMTPUser    string   `json:"smtp_user"`
	SMTPPassEnv string   `json:"smtp_pass_env"`
	From        string   `json:"from"`
	To          []string `json:"to"`
}

type SMSSinkCfg struct {
	Endpoint  string   `json:"endpoint"`
	APIKeyEnv string   `json:"api_key_env"`
	To        []string `json:"to"`
}

type GCPSinkCfg struct {
	PubSubTopicURL      string `json:"pubsub_topic_url"`
	UseGCEMetadataToken bool   `json:"use_gce_metadata_token"`
	CloudLoggingStdout  bool   `json:"cloud_logging_stdout"`
}

type AWSSinkCfg struct {
	SNSTopicARN  string `json:"sns_topic_arn"`
	Region       string `json:"region"`
	AccessKeyEnv string `json:"access_key_env"`
	SecretKeyEnv string `json:"secret_key_env"`
}

type AllowlistCfg struct {
	IPs            []string `json:"ips"`
	CIDRs          []string `json:"cidrs"`
	QAAccounts     []string `json:"qa_accounts"`
	OutboundExtIPs []string `json:"allowed_outbound_external_ips"`
}

type IOCConfig struct {
	AttackerIPsFile  string   `json:"attacker_ips_file"`
	AttackerIPs      []string `json:"attacker_ips"`
	PlantedKeys      []string `json:"planted_keys"`
	LeakedKeys       []string `json:"leaked_internal_keys"`
	CanaryKeys       []string `json:"canary_keys"`
	Tier0Accounts    []string `json:"tier0_accounts"`
	SensitiveDomains []string `json:"sensitive_domains"`
	CampaignPatterns []string `json:"campaign_patterns"`
	RogueUsers       []string `json:"rogue_users"`
}

type ThresholdsCfg struct {
	Slash24BurstIPsPerMin     int `json:"slash24_burst_ips_per_min"`
	IPBindAccountsPer24h      int `json:"ipbind_accounts_per_24h"`
	SprayAccountsPer10m       int `json:"spray_accounts_per_10m"`
	MailSendAccountsPer1h     int `json:"mail_send_accounts_per_1h"`
	SMTPViewsAccountsPer1h    int `json:"smtp_views_accounts_per_1h"`
	TwoFAAccountsPer1h        int `json:"twofa_accounts_per_1h"`
	APIKeyUpdatePerMin        int `json:"apikey_update_per_min"`
	SameKeyNameAccountsPer24h int `json:"same_key_name_accounts_per_24h"`
	LogsLimitAlert            int `json:"logs_limit_alert"`
	LogsOffsetsPer5m          int `json:"logs_offsets_per_5m"`
	LogsCallsPerMin           int `json:"logs_calls_per_min"`
	LogsDateSweepDays         int `json:"logs_date_sweep_days"`
	SMTPAuthFailsPer5m        int `json:"smtp_auth_fails_per_5m"`
	SMTPUsersPerIPPer1h       int `json:"smtp_users_per_ip_per_1h"`
	SSHAuthFailsPer5m         int `json:"ssh_auth_fails_per_5m"`
	MaxWindowMapEntries       int `json:"max_window_map_entries"`
	Nginx4xxBurstPerMin       int `json:"nginx_4xx_burst_per_min"`
}

type DBMonitorCfg struct {
	Enabled                 bool     `json:"enabled"`
	SlowLogPath             string   `json:"slow_log_path"`
	RowsExaminedAlert       int64    `json:"rows_examined_alert"`
	SlowQueriesPerMin       int      `json:"slow_queries_per_min"`
	PollMySQLStatus         bool     `json:"poll_mysql_status"`
	MySQLCommand            []string `json:"mysql_command"`
	PostgresLogPath         string   `json:"postgres_log_path"`
	PostgresDurationAlertMs float64  `json:"postgres_duration_alert_ms"`
	PollPostgresActivity    bool     `json:"poll_postgres_activity"`
	PostgresCommand         []string `json:"postgres_command"`
	PostgresActiveAlert     int      `json:"postgres_active_alert"`
	PollIntervalSeconds     int      `json:"poll_interval_seconds"`
	QPSSpikeMultiplier      float64  `json:"qps_spike_multiplier"`
	BytesSentMBPerMin       float64  `json:"bytes_sent_mb_per_min"`
	ConnSpikeMultiplier     float64  `json:"conn_spike_multiplier"`
}

type HostMonitorCfg struct {
	Enabled                  bool     `json:"enabled"`
	PollIntervalSeconds      int      `json:"poll_interval_seconds"`
	Interfaces               []string `json:"interfaces"`
	EgressSpikeMultiplier    float64  `json:"egress_spike_multiplier"`
	EgressMinMBPerMin        float64  `json:"egress_min_mb_per_min"`
	WatchExternalTCP         bool     `json:"watch_external_tcp"`
	StrictNoExternalTCP      bool     `json:"strict_no_external_tcp"`
	NewExtIPsBurstPer5m      int      `json:"new_ext_ips_burst_per_5m"`
	WatchMySQLPlugins        bool     `json:"watch_mysql_plugins"`
	MySQLPluginDirs          []string `json:"mysql_plugin_dirs"`
	WatchWebAndCron          bool     `json:"watch_web_and_cron"`
	WebDirs                  []string `json:"web_dirs"`
	CronDirs                 []string `json:"cron_dirs"`
	WatchSSHAndPasswd        bool     `json:"watch_ssh_and_passwd"`
	SSHKeyGlobs              []string `json:"ssh_key_globs"`
	PasswdPath               string   `json:"passwd_path"`
	RogueSSHPatterns         []string `json:"rogue_ssh_patterns"`
	RogueFilePatterns        []string `json:"rogue_file_patterns"`
	WatchMemoryScraping      bool     `json:"watch_memory_scraping"`
	ProtectedProcs           []string `json:"protected_procs"`
	WatchCloudMetadata       bool     `json:"watch_cloud_metadata"`
	WatchAgenticProcs        bool     `json:"watch_agentic_procs"`
	InternalSprayThreshold   int      `json:"internal_spray_threshold"`
	WatchLocalLLMServers     bool     `json:"watch_local_llm_servers"`
	WatchCloudExfil          bool     `json:"watch_cloud_exfil"`
	AllowedCloudBuckets      []string `json:"allowed_cloud_buckets"`
	CloudCredGlobs           []string `json:"cloud_cred_globs"`
	WatchKernelNetForwarding bool     `json:"watch_kernel_net_forwarding"`
	EnableEBPF               bool     `json:"enable_ebpf"`
	WatchSystemFIM           bool     `json:"watch_system_fim"`
	SystemFIMGlobs           []string `json:"system_fim_globs"`
	DeletedExeAllowlist      []string `json:"deleted_exe_allowlist"`
}

var validLogTypes = map[string]bool{
	"http_json":    true,
	"nginx_access": true,
	"sql_errorlog": true,
	"audit_delim":  true,
	"audit_csv":    true,
	"mysql_slow":   true,
	"smtp":         true,
	"ssh_auth":     true,
	"syslog":       true,
}

var validSinkNames = map[string]bool{
	"slack": true,
	"email": true,
	"sms":   true,
	"gcp":   true,
	"aws":   true,
	"ward":  true,
}

// IsValidLogType reports whether t is a recognized watchd log input type.
func IsValidLogType(t string) bool {
	return validLogTypes[strings.TrimSpace(t)]
}

// IsValidSeverity reports whether s is a valid watchd alert severity (P0, P1, P2).
func IsValidSeverity(s string) bool {
	return s == "P0" || s == "P1" || s == "P2"
}

// IsValidSinkName reports whether name is a recognized built-in alert sink name.
func IsValidSinkName(name string) bool {
	return validSinkNames[strings.TrimSpace(name)]
}

func Default() *Config {
	hn, _ := os.Hostname()
	return &Config{
		HostName:          hn,
		PIDFile:           "/run/watchd/watchd.pid",
		StatusFile:        "/run/watchd/status.json",
		BundlePollSeconds: 300,
		TrustedLBIPs:      nil,
		CheckLBVia:        false,
		ExpectedViaHeader: "",
		Alert: AlertConfig{
			CooldownSeconds: 300,
			MinSeverity:     "P1",
			QueueSize:       256,
		},
		Thresholds: ThresholdsCfg{
			Slash24BurstIPsPerMin:     20,
			IPBindAccountsPer24h:      2,
			SprayAccountsPer10m:       5,
			MailSendAccountsPer1h:     5,
			SMTPViewsAccountsPer1h:    5,
			TwoFAAccountsPer1h:        2,
			APIKeyUpdatePerMin:        20,
			SameKeyNameAccountsPer24h: 3,
			LogsLimitAlert:            500,
			LogsOffsetsPer5m:          5,
			LogsCallsPerMin:           20,
			LogsDateSweepDays:         30,
			SMTPAuthFailsPer5m:        15,
			SMTPUsersPerIPPer1h:       5,
			SSHAuthFailsPer5m:         15,
			MaxWindowMapEntries:       10000,
			Nginx4xxBurstPerMin:       30,
		},
		DBMonitor: DBMonitorCfg{
			Enabled:                 false,
			RowsExaminedAlert:       100000,
			SlowQueriesPerMin:       20,
			MySQLCommand:            []string{"mysql", "-N", "-B", "-e", "SHOW GLOBAL STATUS"},
			PostgresDurationAlertMs: 5000,
			PostgresCommand:         []string{"psql", "-t", "-A", "-c", "SELECT count(*), count(*) FILTER (WHERE state='active'), count(*) FILTER (WHERE wait_event_type='Lock') FROM pg_stat_activity"},
			PostgresActiveAlert:     50,
			PollIntervalSeconds:     30,
			QPSSpikeMultiplier:      4.0,
			BytesSentMBPerMin:       50.0,
			ConnSpikeMultiplier:     3.0,
		},
		HostMonitor: HostMonitorCfg{
			Enabled:                  true,
			PollIntervalSeconds:      30,
			EgressSpikeMultiplier:    3.0,
			EgressMinMBPerMin:        50.0,
			WatchExternalTCP:         true,
			StrictNoExternalTCP:      false,
			NewExtIPsBurstPer5m:      20,
			WatchMySQLPlugins:        true,
			MySQLPluginDirs:          []string{"/usr/lib64/mysql/plugin", "/usr/lib/mysql/plugin"},
			WatchWebAndCron:          true,
			WebDirs:                  []string{"/var/www/html"},
			CronDirs:                 []string{"/etc/cron.d"},
			WatchSSHAndPasswd:        true,
			SSHKeyGlobs:              []string{"/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys"},
			PasswdPath:               "/etc/passwd",
			WatchMemoryScraping:      true,
			ProtectedProcs:           []string{"mysqld", "postgres", "vault"},
			WatchCloudMetadata:       true,
			WatchAgenticProcs:        true,
			InternalSprayThreshold:   10,
			WatchLocalLLMServers:     true,
			WatchCloudExfil:          true,
			WatchKernelNetForwarding: true,
			EnableEBPF:               true,
			CloudCredGlobs: []string{
				"/root/.aws/credentials",
				"/home/*/.aws/credentials",
				"/root/.config/gcloud/credentials.db",
				"/home/*/.config/gcloud/credentials.db",
				"/root/.config/gcloud/application_default_credentials.json",
				"/home/*/.config/gcloud/application_default_credentials.json",
				"/root/.azure/accessTokens.json",
				"/home/*/.azure/accessTokens.json",
				"/root/.azure/msal_token_cache.json",
				"/home/*/.azure/msal_token_cache.json",
				"/root/.config/rclone/rclone.conf",
				"/home/*/.config/rclone/rclone.conf",
				"/root/.s3cfg",
				"/home/*/.s3cfg",
				"/root/.mc/config.json",
				"/home/*/.mc/config.json",
			},
			WatchSystemFIM: true,
			SystemFIMGlobs: []string{
				"/etc/ld.so.preload",
				"/etc/sudoers",
				"/etc/sudoers.d/*",
				"/etc/pam.d/*",
				"/etc/systemd/system/*.service",
				"/etc/shadow",
				"/etc/profile",
				"/etc/bash.bashrc",
				"/root/.bashrc",
				"/home/*/.bashrc",
				"/root/.profile",
				"/home/*/.profile",
				"/etc/apt/sources.list",
				"/etc/apt/sources.list.d/*",
				"/etc/yum.repos.d/*",
				"/root/.claude/settings.json",
				"/home/*/.claude/settings.json",
				"/root/.mcp.json",
				"/home/*/.mcp.json",
				"/home/*/.cursor/rules/*",
				"/root/.gemini/settings.json",
				"/home/*/.gemini/settings.json",
				"/root/.codex/config.toml",
				"/home/*/.codex/config.toml",
			},
		},
		SelfDefense: SelfDefenseCfg{
			HeartbeatMethod:          "POST",
			HeartbeatIntervalSeconds: 60,
			AlertOnShutdown:          true,
			MaintenanceTokenEnv:      "WATCHD_MAINTENANCE_TOKEN",
			MaintenanceFile:          "/run/watchd/maintenance",
			MaintenanceMaxMinutes:    60,
			WatchConfigIntegrity:     true,
		},
	}
}

func Load(path string) (*Config, error) {
	cfg := Default()
	if path == "" {
		return cfg, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("config %q contains unexpected trailing JSON content", path)
		}
		return nil, fmt.Errorf("config %q trailing content error: %w", path, err)
	}
	if cfg.HostName == "" {
		cfg.HostName, _ = os.Hostname()
	}
	if cfg.Alert.Sinks.Slack.WebhookURL == "" && cfg.Alert.SlackWebhookURL != "" {
		cfg.Alert.Sinks.Slack.WebhookURL = cfg.Alert.SlackWebhookURL
	}
	if cfg.IOCs.AttackerIPsFile != "" {
		ips, err := loadLineList(cfg.IOCs.AttackerIPsFile)
		if err != nil {
			return nil, fmt.Errorf("load attacker_ips_file %q: %w", cfg.IOCs.AttackerIPsFile, err)
		}
		cfg.IOCs.AttackerIPs = append(cfg.IOCs.AttackerIPs, ips...)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate normalizes and checks semantic constraints on loaded configuration.
func (c *Config) Validate() error {
	for i := range c.LogInputs {
		c.LogInputs[i].Type = strings.TrimSpace(c.LogInputs[i].Type)
		if !IsValidLogType(c.LogInputs[i].Type) {
			return fmt.Errorf("unknown log_inputs type %q for path %q", c.LogInputs[i].Type, c.LogInputs[i].Path)
		}
	}
	if c.CheckLBVia && strings.TrimSpace(c.ExpectedViaHeader) == "" {
		return fmt.Errorf("check_lb_via is enabled but expected_via_header is empty")
	}
	c.Alert.MinSeverity = strings.TrimSpace(c.Alert.MinSeverity)
	if c.Alert.MinSeverity != "" && !IsValidSeverity(c.Alert.MinSeverity) {
		return fmt.Errorf("invalid alert.min_severity %q (want P0, P1, or P2)", c.Alert.MinSeverity)
	}
	if len(c.Alert.Routes) > 0 {
		normalized := make(map[string][]string, len(c.Alert.Routes))
		for rawSev, sinks := range c.Alert.Routes {
			sev := strings.TrimSpace(rawSev)
			if !IsValidSeverity(sev) {
				return fmt.Errorf("invalid alert.routes severity key %q (want P0, P1, or P2)", rawSev)
			}
			cleanSinks := make([]string, 0, len(sinks))
			for _, rawName := range sinks {
				name := strings.TrimSpace(rawName)
				if !IsValidSinkName(name) {
					return fmt.Errorf("unknown sink %q in alert.routes[%s]", rawName, sev)
				}
				cleanSinks = append(cleanSinks, name)
			}
			normalized[sev] = cleanSinks
		}
		c.Alert.Routes = normalized
	}
	for _, lb := range c.TrustedLBIPs {
		s := strings.TrimSpace(lb)
		if s == "" {
			continue
		}
		if _, err := netip.ParseAddr(s); err != nil {
			if _, pErr := netip.ParsePrefix(s); pErr != nil {
				return fmt.Errorf("invalid trusted_lb_ips entry %q: must be IP or CIDR", lb)
			}
		}
	}
	for _, rawIP := range c.Allowlist.IPs {
		s := strings.TrimSpace(rawIP)
		if s != "" && net.ParseIP(s) == nil {
			return fmt.Errorf("invalid allowlist.ips entry %q", rawIP)
		}
	}
	for _, rawIP := range c.Allowlist.OutboundExtIPs {
		s := strings.TrimSpace(rawIP)
		if s != "" && net.ParseIP(s) == nil {
			return fmt.Errorf("invalid allowlist.allowed_outbound_external_ips entry %q", rawIP)
		}
	}
	for _, cidr := range c.Allowlist.CIDRs {
		s := strings.TrimSpace(cidr)
		if s == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(s); err != nil {
			return fmt.Errorf("invalid allowlist.cidrs entry %q: %w", cidr, err)
		}
	}
	for _, pat := range c.IOCs.CampaignPatterns {
		if _, err := regexp.Compile(pat); err != nil {
			return fmt.Errorf("invalid iocs.campaign_patterns regex %q: %w", pat, err)
		}
	}
	for _, pat := range c.HostMonitor.RogueSSHPatterns {
		if _, err := regexp.Compile(pat); err != nil {
			return fmt.Errorf("invalid host_monitor.rogue_ssh_patterns regex %q: %w", pat, err)
		}
	}
	for _, pat := range c.HostMonitor.RogueFilePatterns {
		if _, err := regexp.Compile(pat); err != nil {
			return fmt.Errorf("invalid host_monitor.rogue_file_patterns regex %q: %w", pat, err)
		}
	}
	if c.Thresholds.MaxWindowMapEntries < 0 {
		return fmt.Errorf("invalid thresholds.max_window_map_entries %d: must be >= 0", c.Thresholds.MaxWindowMapEntries)
	}
	return nil
}

func loadLineList(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, ','); idx > 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line != "ip" && line != "ip_address" {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}
