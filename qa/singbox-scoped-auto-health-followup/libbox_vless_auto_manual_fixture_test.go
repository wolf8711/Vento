package libbox

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing/service"
)

// The initial scheduled test is allowed to complete; a separate manual run
// deliberately holds both real health HTTP requests until native retirement.
// No external peer/network, no application payload or connected-status claim.
func TestVentoQAVLESSAutoManualHealthRetire(t *testing.T) {
	qaCommandSetup(t)
	var health, held, cancelled, other atomic.Int32
	var hold atomic.Bool
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			other.Add(1)
			w.WriteHeader(404)
			return
		}
		health.Add(1)
		if hold.Load() {
			held.Add(1)
			select {
			case <-r.Context().Done():
				cancelled.Add(1)
			case <-time.After(12 * time.Second):
				w.WriteHeader(500)
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	target := origin.Listener.Addr().String()
	a, b, c := qaStartVLESSPeer(t, target), qaStartVLESSPeer(t, target), qaStartVLESSPeer(t, target)
	var config string
	cmd, err := newCommandServerVentoQA(qaCommandHandler{}, nil, func(opts daemon.ServiceOptions) (*daemon.StartedService, error) {
		opts.Context = service.ContextWith[adapter.PlatformInterface](opts.Context, qaCommandRuntimePlatform{&platformInterfaceStub{}})
		var started *daemon.StartedService
		var e error
		started, config, e = daemon.NewVentoQAVLESSAutoCommandScopedService(opts, a.port(), b.port(), c.port(), uint16(origin.Listener.Addr().(*net.TCPAddr).Port))
		return started, e
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cmd.Close()
	if err = cmd.StartOrReloadService(config, nil); err != nil {
		t.Fatal(err)
	}
	await := func(description string, timeout time.Duration, condition func() bool) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for !condition() && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if !condition() {
			t.Fatalf("%s timeout a=%d b=%d c=%d health=%d held=%d cancelled=%d", description, a.exactHeader.Load(), b.exactHeader.Load(), c.accepts.Load(), health.Load(), held.Load(), cancelled.Load())
		}
	}
	await("exact startup health", 6*time.Second, func() bool { return health.Load() >= 2 && a.exactHeader.Load() >= 1 && b.exactHeader.Load() >= 1 })
	// Wait the actual peer TCP forwarding workers to close before starting
	// the manual health fixture. This avoids counting startup as manual.
	activeEmpty := func() bool {
		count := 0
		for _, p := range []*qaVLESSPeer{a, b} {
			p.active.Range(func(k, v any) bool { count++; return true })
		}
		return count == 0
	}
	await("startup peer sockets closed", 4*time.Second, activeEmpty)
	if a.exactHeader.Load() != 1 || b.exactHeader.Load() != 1 || health.Load() != 2 || c.accepts.Load() != 0 {
		t.Fatal("unexpected startup witness")
	}
	hold.Store(true)
	if _, err = cmd.URLTest(context.Background(), &daemon.URLTestRequest{OutboundTag: "auto"}); err != nil {
		t.Fatal(err)
	}
	await("manual held health", 6*time.Second, func() bool { return held.Load() >= 2 })
	if a.exactHeader.Load() != 2 || b.exactHeader.Load() != 2 || c.accepts.Load() != 0 || health.Load() != 4 {
		t.Fatal("manual run did not use only granted members")
	}
	// An individually requested denied outbound cannot inherit the group's
	// permission. The independent peer never forwards outside loopback.
	if _, err = cmd.URLTest(context.Background(), &daemon.URLTestRequest{OutboundTag: "peer-c"}); err == nil {
		t.Fatal("ungranted direct health RPC accepted")
	}
	started := time.Now()
	if err = cmd.CloseService(); err != nil {
		t.Fatal(err)
	}
	await("both held origins cancelled", 5*time.Second, func() bool { return cancelled.Load() == 2 })
	await("retired peer sockets closed", 5*time.Second, activeEmpty)
	elapsed := time.Since(started)
	if a.exactHeader.Load() != 2 || b.exactHeader.Load() != 2 || c.accepts.Load() != 0 || health.Load() != 4 || other.Load() != 0 || elapsed >= 10*time.Second {
		t.Fatalf("ungranted/stale health or delayed retirement a=%d b=%d c=%d health=%d other=%d elapsed=%s", a.exactHeader.Load(), b.exactHeader.Load(), c.accepts.Load(), health.Load(), other.Load(), elapsed)
	}
	if _, err = cmd.URLTest(context.Background(), &daemon.URLTestRequest{OutboundTag: "auto"}); err == nil {
		t.Fatal("retired command accepted new health run")
	}
	fmt.Printf("VENTO_QA_AUTO_MANUAL_HEALTH_RETIRE_PASS startup=2 manual=2 held_closed=2 denied_accepts=0 native_close_ms=%d\n", elapsed.Milliseconds())
}
