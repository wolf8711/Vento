package libbox

import (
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

// The witness sends no application requests. Any peer connection is from
// the actual native URLTest startup health scheduler (not a synthetic dial).
// The unrelated member C has identical transport credentials but no grant.
func TestVentoQAVLESSAutoStartupHealth(t *testing.T) {
	qaCommandSetup(t)
	var health, other atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			health.Add(1)
		} else {
			other.Add(1)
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
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if a.exactHeader.Load() > 0 && b.exactHeader.Load() > 0 && health.Load() >= 2 {
			// The real batch may finish in different orders; wait for its
			// local third peer to either appear or remain untouched.
			time.Sleep(500 * time.Millisecond)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err = cmd.CloseService(); err != nil {
		t.Fatal(err)
	}
	if a.exactHeader.Load() < 1 || b.exactHeader.Load() < 1 || health.Load() < 2 || other.Load() != 0 || a.badHeader.Load() != 0 || b.badHeader.Load() != 0 {
		t.Fatalf("startup probe fixture missing live authorized witnesses a=%d b=%d c=%d health=%d other=%d", a.exactHeader.Load(), b.exactHeader.Load(), c.accepts.Load(), health.Load(), other.Load())
	}
	if c.accepts.Load() != 0 {
		fmt.Printf("VENTO_QA_AUTO_STARTUP_UNAUTHORIZED_PROBE a=%d b=%d denied_accepts=%d denied_headers=%d health=%d\n", a.exactHeader.Load(), b.exactHeader.Load(), c.accepts.Load(), c.exactHeader.Load(), health.Load())
		t.Fatal("native URLTest startup reached ungranted peer")
	}
	fmt.Printf("VENTO_QA_AUTO_STARTUP_HEALTH_PASS a=%d b=%d denied_accepts=0 health=%d\n", a.exactHeader.Load(), b.exactHeader.Load(), health.Load())
}
