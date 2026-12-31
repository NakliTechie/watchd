package main

import (
	"testing"
)

func TestToolManifestParityAndSafety(t *testing.T) {
	m := buildToolManifest()
	if m.Name != "watchd" || m.DriverDoc != "DRIVER.md" {
		t.Fatalf("unexpected manifest header: %+v", m)
	}
	seen := make(map[string]ToolCommand, len(m.Commands))
	for _, c := range m.Commands {
		if c.Name == "" || c.Summary == "" {
			t.Fatalf("command missing name or summary: %+v", c)
		}
		if _, dup := seen[c.Name]; dup {
			t.Fatalf("duplicate command in manifest: %s", c.Name)
		}
		if !c.Delegable && c.PersonOnly == "" {
			t.Fatalf("non-delegable command %q must state explicit person_only_reason", c.Name)
		}
		seen[c.Name] = c
	}

	required := []string{"run", "scan", "hunt", "sync-feeds", "import-sigma", "gen-decoy", "validate", "test-alert", "reload", "status", "manifest", "version"}
	for _, name := range required {
		if _, ok := seen[name]; !ok {
			t.Fatalf("manifest missing CLI command %q", name)
		}
	}
	for _, personOnly := range []string{"run", "reload", "test-alert"} {
		if seen[personOnly].Delegable {
			t.Fatalf("command %q must be marked non-delegable (person-only)", personOnly)
		}
	}
}
