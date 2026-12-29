package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
)

func TestGuestRecovery31DaemonEvidence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	original := sbxguest.Config{SchemaVersion: sbxguest.SchemaVersion, ProxyHost: "192.0.2.1", ProxyPort: 36101, ProxyPassword: "private-placeholder"}
	raw, err := original.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sbxguest.ParseConfig(append(raw, []byte("{}")...)); err == nil {
		t.Fatal("accepted concatenated configurations")
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cfg, err := readDaemonConfig(f)
	if err != nil {
		t.Fatal(err)
	}
	cfg.StateDirectory = filepath.ToSlash(dir)
	cfg.SourceID = "99:174"
	state := sbxguest.NewState(cfg, "boot", 81)
	stale := sbxguest.StatePath(cfg) + ".tmp"
	if err := os.WriteFile(stale, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := publishHeartbeat(cfg, state); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(stale); err != nil || string(data) != "existing" {
		t.Fatal("overwrote unrelated stale temp file")
	}
	state.Syncs++
	if err := publishHeartbeat(cfg, state); err != nil {
		t.Fatal(err)
	}
	current, err := sbxguest.ReadState(cfg)
	if err != nil || current.ConfigSourceID != cfg.SourceID || current.Syncs != 1 {
		t.Fatal("heartbeat replacement lost generation")
	}
	if strings.Contains(string(sbxguest.RenderState(current)), "private-placeholder") {
		t.Fatal("credentials in heartbeat")
	}
	cfg.StateDirectory = filepath.ToSlash(path)
	if err := publishHeartbeat(cfg, state); err == nil || !strings.Contains(err.Error(), "publish guest heartbeat") {
		t.Fatal("storage failure lost")
	}
}
