package main

import (
	"testing"

	"github.com/atrium-solutions/watchd/internal/alert"
	"github.com/atrium-solutions/watchd/internal/config"
	"github.com/atrium-solutions/watchd/internal/dbmon"
	"github.com/atrium-solutions/watchd/internal/rules"
)

func TestRouteHandlerRejectsUnknownType(t *testing.T) {
	cfg := config.Default()
	cfg.Alert.Silent = true
	disp, err := alert.NewDispatcher(cfg.Alert, "cli-test")
	if err != nil {
		t.Fatal(err)
	}
	defer disp.Close()
	eng := rules.New(cfg, disp)
	dbm := dbmon.New(cfg.DBMonitor, disp)

	if _, err := routeHandler("ssh_ath", eng, dbm); err == nil {
		t.Fatalf("expected error for unknown log type ssh_ath")
	}
	if fn, err := routeHandler("http_json", eng, dbm); err != nil || fn == nil {
		t.Fatalf("expected valid handler for explicit http_json, got err=%v", err)
	}
}
