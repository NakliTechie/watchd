package main

import (
	"encoding/json"
	"fmt"
)

// ToolCommand declares one CLI-dispatchable watchd command for agent/automation parity ("two doors, one core").
type ToolCommand struct {
	Name         string   `json:"name"`
	Summary      string   `json:"summary"`
	Flags        []string `json:"flags"`
	MutatesState bool     `json:"mutates_state"`
	RequiresRoot bool     `json:"requires_root"`
	Delegable    bool     `json:"delegable"`
	PersonOnly   string   `json:"person_only_reason,omitempty"`
}

// ToolManifest is the machine-readable agent contract emitted by `watchd manifest`.
type ToolManifest struct {
	Name          string        `json:"name"`
	Version       string        `json:"version"`
	SchemaVersion string        `json:"schema_version"`
	DriverDoc     string        `json:"driver_doc"`
	Commands      []ToolCommand `json:"commands"`
}

func buildToolManifest() ToolManifest {
	return ToolManifest{
		Name:          "watchd",
		Version:       version,
		SchemaVersion: "1.0",
		DriverDoc:     "DRIVER.md",
		Commands: []ToolCommand{
			{
				Name:         "run",
				Summary:      "Run 24x7 silent Linux/log/DB/eBPF security daemon",
				Flags:        []string{"-config", "-rules", "-heartbeat-url", "-silent"},
				MutatesState: true,
				RequiresRoot: true,
				Delegable:    false,
				PersonOnly:   "Starting or modifying a privileged production root daemon requires explicit operator approval.",
			},
			{
				Name:         "scan",
				Summary:      "Offline single-file or stdin log scan against built-in and custom rules",
				Flags:        []string{"-file", "-stdin", "-type", "-config", "-rules", "-notify"},
				MutatesState: false,
				RequiresRoot: false,
				Delegable:    true,
			},
			{
				Name:         "hunt",
				Summary:      "Offline IOC hunt across logs, .gz, and .zip archives with IP-rotation, LLM-gateway, and scorecard analyses",
				Flags:        []string{"-indicators", "-rotation", "-llm-gateway", "-scorecard", "-json", "-ward-signals"},
				MutatesState: false,
				RequiresRoot: false,
				Delegable:    true,
			},
			{
				Name:         "sync-feeds",
				Summary:      "Fetch external HTTPS IOC feeds and write a SHA-256-hashed rules.d bundle",
				Flags:        []string{"-out", "-base-url"},
				MutatesState: true,
				RequiresRoot: false,
				Delegable:    true,
			},
			{
				Name:         "import-sigma",
				Summary:      "Convert Sigma YAML files or directories into a hot-reloadable rules.d JSON bundle",
				Flags:        []string{"-in", "-out"},
				MutatesState: true,
				RequiresRoot: false,
				Delegable:    true,
			},
			{
				Name:         "gen-decoy",
				Summary:      "Generate a per-install randomized honey .env file and matching canary_keys",
				Flags:        []string{"-out"},
				MutatesState: true,
				RequiresRoot: false,
				Delegable:    true,
			},
			{
				Name:         "validate",
				Summary:      "Validate watchd config JSON and compile all rules.d bundles",
				Flags:        []string{"-config", "-rules"},
				MutatesState: false,
				RequiresRoot: false,
				Delegable:    true,
			},
			{
				Name:         "test-alert",
				Summary:      "Dispatch a synthetic alert to verify configured alerting sinks",
				Flags:        []string{"-config", "-severity"},
				MutatesState: true,
				RequiresRoot: false,
				Delegable:    false,
				PersonOnly:   "Sending live alerts to external Slack/Email/SMS/SNS/PubSub channels requires operator confirmation.",
			},
			{
				Name:         "reload",
				Summary:      "Send SIGHUP to a running watchd daemon to hot-reload rules.d",
				Flags:        []string{"-config", "-pidfile"},
				MutatesState: true,
				RequiresRoot: true,
				Delegable:    false,
				PersonOnly:   "Signaling a privileged production daemon requires explicit operator approval.",
			},
			{
				Name:         "status",
				Summary:      "Read the running daemon status JSON snapshot",
				Flags:        []string{"-config", "-statusfile"},
				MutatesState: false,
				RequiresRoot: false,
				Delegable:    true,
			},
			{
				Name:         "manifest",
				Summary:      "Print the machine-readable JSON tool manifest for agents and automation",
				Flags:        []string{},
				MutatesState: false,
				RequiresRoot: false,
				Delegable:    true,
			},
			{
				Name:         "version",
				Summary:      "Print the watchd binary version",
				Flags:        []string{},
				MutatesState: false,
				RequiresRoot: false,
				Delegable:    true,
			},
		},
	}
}

func cmdManifest() {
	b, _ := json.MarshalIndent(buildToolManifest(), "", "  ")
	fmt.Println(string(b))
}
