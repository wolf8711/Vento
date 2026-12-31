package xray

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
)

// This is an accessor/lifecycle test, deliberately no TUN, socket or network.
// Android instrumentation independently measures actual TUN payloads.
func TestVentoTunTrafficCounters(t *testing.T) {
	if got := TunTrafficCounters(); got != "" {
		t.Fatal("counter without runtime", got)
	}
	coreServerMu.Lock()
	busy := TunTrafficCounters()
	coreServerMu.Unlock()
	if busy != "" {
		t.Fatal("busy runtime exposed counters")
	}
	cfg, err := core.LoadConfig("json", strings.NewReader(`{"log":{"loglevel":"none"},"stats":{},"outbounds":[{"protocol":"blackhole"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { coreServerMu.Lock(); defer coreServerMu.Unlock(); _ = instance.Close(); coreServer = nil }()
	coreServerMu.Lock()
	coreServer = instance
	coreServerMu.Unlock()
	if got := TunTrafficCounters(); got != "" {
		t.Fatal("non-running runtime exposed counters", got)
	}
	if err = instance.Start(); err != nil {
		t.Fatal(err)
	}
	if got := TunTrafficCounters(); got != "" {
		t.Fatal("missing counters represented as zero", got)
	}
	other, err := instance.Stats.GetOrRegisterCounter("inbound>>>other>>>traffic>>>uplink")
	if err != nil {
		t.Fatal(err)
	}
	other.Add(999)
	if got := TunTrafficCounters(); got != "" {
		t.Fatal("unrelated tag counted", got)
	}
	up, err := instance.Stats.GetOrRegisterCounter("inbound>>>tun-in>>>traffic>>>uplink")
	if err != nil {
		t.Fatal(err)
	}
	if got := TunTrafficCounters(); got != "" {
		t.Fatal("one-sided counters represented as zero", got)
	}
	down, err := instance.Stats.GetOrRegisterCounter("inbound>>>tun-in>>>traffic>>>downlink")
	if err != nil {
		t.Fatal(err)
	}
	if got := TunTrafficCounters(); got != "0:0" {
		t.Fatal("real idle counters not recognized", got)
	}
	up.Add(25)
	down.Add(80)
	for i := 0; i < 2; i++ {
		if got := TunTrafficCounters(); got != "25:80" {
			t.Fatal("invalid or reset sample", got)
		}
	}
	down.Add(-81)
	if got := TunTrafficCounters(); got != "" {
		t.Fatal("negative value exposed", got)
	}
	if err = instance.Close(); err != nil {
		t.Fatal(err)
	}
	if got := TunTrafficCounters(); got != "" {
		t.Fatal("closed runtime exposed sample", got)
	}
}
