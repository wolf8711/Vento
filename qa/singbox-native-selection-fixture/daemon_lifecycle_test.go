package daemon

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxservice "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/group"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/filemanager"
)

const ventoQADaemonConfig = `{
 "log":{"level":"error"},
 "outbounds":[
  {"type":"selector","tag":"auto","outbounds":["peer-a","peer-b"],"default":"peer-a"},
  {"type":"direct","tag":"peer-a"},
  {"type":"direct","tag":"peer-b"}
 ],
 "route":{"final":"auto"}
}`

func ventoQADaemonOptions(t *testing.T, parent context.Context) ServiceOptions {
	t.Helper()
	ctx := filemanager.WithDefault(parent, t.TempDir(), t.TempDir(), os.Getuid(), os.Getgid())
	// The production include registry imports daemon through its API
	// service. Inside daemon tests register the exact real components used
	// by this config instead of introducing a test package import cycle.
	out := outbound.NewRegistry()
	direct.RegisterOutbound(out)
	group.RegisterSelector(out)
	dnsRegistry := dns.NewTransportRegistry()
	local.RegisterTransport(dnsRegistry)
	ctx = box.Context(ctx, inbound.NewRegistry(), out, endpoint.NewRegistry(),
		dnsRegistry, boxservice.NewRegistry(), certificate.NewRegistry())
	return ServiceOptions{Context: ctx, LogMaxLines: 32}
}

func ventoQADaemonPlan(config string) ventoQAPlan {
	return ventoQAPlan{Version: 1, Digest: sha256.Sum256([]byte(config)),
		Paths: [][]adapter.VentoTestMember{{
			{Tag: "auto", Type: "selector"}, {Tag: "peer-a", Type: "direct", AllowDirect: true},
		}}}
}
func ventoQANewDaemon(t *testing.T, config string) *StartedService {
	t.Helper()
	service, err := newVentoQAScopedService(ventoQADaemonOptions(t, context.Background()), ventoQADaemonPlan(config))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Close)
	return service
}

func ventoQADaemonHTTP(t *testing.T, instance *Instance, reqCtx context.Context, address string, allow bool) (net.Conn, <-chan error) {
	t.Helper()
	if instance == nil || instance.router == nil {
		t.Fatal("no real Box router")
	}
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	client.SetDeadline(time.Now().Add(4 * time.Second))
	server.SetDeadline(time.Now().Add(4 * time.Second))
	finish := make(chan error, 1)
	go instance.router.RouteConnectionEx(reqCtx, server, adapter.InboundContext{
		Destination: M.ParseSocksaddr(address)}, N.OnceClose(func(err error) { finish <- err }))
	if !allow {
		select {
		case err := <-finish:
			if !errors.Is(err, adapter.ErrVentoTestSelectionDenied) {
				t.Fatalf("route rejected for wrong reason: %v", err)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("denied route did not terminate")
		}
		client.Close()
		return client, finish
	}
	if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: local-fixture\r\nConnection: keep-alive\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("HTTP %d", resp.StatusCode)
	}
	return client, finish
}

func TestVentoQADaemonLifecycle(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(204) }))
	defer origin.Close()
	address := origin.Listener.Addr().String()
	a, b := ventoQANewDaemon(t, ventoQADaemonConfig), ventoQANewDaemon(t, ventoQADaemonConfig)
	ctx, cancel := context.WithCancel(context.Background())
	if err := a.StartOrReloadService(ctx, ventoQADaemonConfig, nil); err != nil {
		t.Fatal(err)
	}
	cancel() // request lifetime is not the committed service owner lifetime
	if err := b.StartOrReloadService(context.Background(), ventoQADaemonConfig, nil); err != nil {
		t.Fatal(err)
	}
	aInstance, bInstance := a.Instance(), b.Instance()
	if aInstance == nil || bInstance == nil || aInstance == bInstance ||
		!adapter.VentoQAHasScope(aInstance.Context()) || !adapter.VentoQAHasScope(bInstance.Context()) {
		t.Fatal("owner not preserved through real Box creation")
	}
	active, _ := ventoQADaemonHTTP(t, aInstance, context.Background(), address, true)
	active.Close()
	sibling, _ := ventoQADaemonHTTP(t, bInstance, context.Background(), address, true)
	sibling.Close()
	// Exact same tag/type/config but foreign owner cannot authorize traffic.
	ventoQADaemonHTTP(t, aInstance, b.ventoQA.scope.Context(context.Background()), address, false)
	if hits.Load() != 2 {
		t.Fatal("foreign owner reached origin")
	}
	// Reject reload before upstream interruptStart or touching the live instance.
	if err := a.StartOrReloadService(context.Background(), ventoQADaemonConfig, nil); !errors.Is(err, errVentoQALifecycle) {
		t.Fatalf("reload: %v", err)
	}
	if a.Instance() != aInstance {
		t.Fatal("reload replaced live owner")
	}
	if err := a.CheckConfig(context.Background(), ventoQADaemonConfig); !errors.Is(err, errVentoQALifecycle) {
		t.Fatal("unowned duplicate Box allowed")
	}
	after, _ := ventoQADaemonHTTP(t, aInstance, context.Background(), address, true)
	after.Close()
	if _, err := a.SelectOutbound(context.Background(), &SelectOutboundRequest{GroupTag: "auto", OutboundTag: "peer-b"}); err != nil {
		t.Fatal(err)
	}
	ventoQADaemonHTTP(t, aInstance, context.Background(), address, false)
	if hits.Load() != 3 {
		t.Fatal("denied leaf reached origin")
	}
	if _, err := a.SelectOutbound(context.Background(), &SelectOutboundRequest{GroupTag: "auto", OutboundTag: "peer-a"}); err != nil {
		t.Fatal(err)
	}
	live, finished := ventoQADaemonHTTP(t, aInstance, context.Background(), address, true)
	defer live.Close()
	select {
	case <-finished:
		t.Fatal("flow already closed before explicit retirement")
	default:
	}
	if err := a.CloseService(); err != nil {
		t.Fatal(err)
	}
	observed, closeErr := a.ventoQA.recordedClose()
	if !observed || closeErr != nil || a.Instance() != nil {
		t.Fatal("actual instance close not witnessed", observed, closeErr)
	}
	select {
	case <-finished:
	case <-time.After(4 * time.Second):
		t.Fatal("live flow did not retire")
	}
	if err := a.StartOrReloadService(context.Background(), ventoQADaemonConfig, nil); !errors.Is(err, errVentoQALifecycle) {
		t.Fatal("retired owner reused")
	}
	if _, err := adapter.VentoQABindIngress(a.ctx, context.Background()); !errors.Is(err, adapter.ErrVentoTestSelectionDenied) {
		t.Fatal("retired ingress admitted", err)
	}
	still, _ := ventoQADaemonHTTP(t, bInstance, context.Background(), address, true)
	still.Close()
	if b.Instance() != bInstance || hits.Load() != 5 {
		t.Fatal("sibling stopped or changed")
	}
	fmt.Println("VENTO_QA_DAEMON_PASS boxes=2 http204=5 denied_payload=0 reload_preserved=1 actual_close=1 sibling_alive=1 retired_reuse=0")
}

func TestVentoQADaemonPlanDenial(t *testing.T) {
	cases := []func(*ventoQAPlan){
		func(p *ventoQAPlan) { p.Version = 99 },
		func(p *ventoQAPlan) { p.Digest = [32]byte{} },
		func(p *ventoQAPlan) { p.Paths = nil },
		func(p *ventoQAPlan) { p.Paths[0][1].AllowDirect = false },
		func(p *ventoQAPlan) { p.Paths = append(p.Paths, p.Paths[0]) },
		func(p *ventoQAPlan) { p.Paths[0][1].Tag = "auto" },
		func(p *ventoQAPlan) { p.Paths[0][0].Type = "socks" },
		func(p *ventoQAPlan) { p.Paths[0][1].Tag = "" },
	}
	for i, mutate := range cases {
		p := ventoQADaemonPlan(ventoQADaemonConfig)
		mutate(&p)
		if s, err := newVentoQAScopedService(ventoQADaemonOptions(t, context.Background()), p); s != nil || !errors.Is(err, errVentoQALifecycle) {
			t.Fatalf("invalid plan %d accepted: %v", i, err)
		}
	}
	for _, mode := range []string{"digest", "options", "cancelled", "parse"} {
		config := ventoQADaemonConfig
		if mode == "parse" {
			config = "{"
		}
		q := ventoQANewDaemon(t, config)
		request, cancel := context.WithCancel(context.Background())
		var opts *OverrideOptions
		actual := config
		if mode == "digest" {
			actual += " "
		}
		if mode == "options" {
			opts = &OverrideOptions{}
		}
		if mode == "cancelled" {
			cancel()
		}
		err := q.StartOrReloadService(request, actual, opts)
		cancel()
		if err == nil || q.Instance() != nil {
			t.Fatalf("%s activated: %v", mode, err)
		}
		if err := q.StartOrReloadService(context.Background(), config, nil); !errors.Is(err, errVentoQALifecycle) {
			t.Fatalf("%s reused owner: %v", mode, err)
		}
		if _, err := adapter.VentoQABindIngress(q.ctx, context.Background()); !errors.Is(err, adapter.ErrVentoTestSelectionDenied) {
			t.Fatalf("%s owner not retired", mode)
		}
	}
	fmt.Println("VENTO_QA_DAEMON_PASS invalid_plan=8 denied_activation=4 no_instance=4 reuse_denied=4")
}

func TestVentoQADaemonUnscopedAndImmutable(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(204) }))
	defer origin.Close()
	plan := ventoQADaemonPlan(ventoQADaemonConfig)
	a, err := newVentoQAScopedService(ventoQADaemonOptions(t, context.Background()), plan)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	// Changing the plan's caller-owned slice after constructor doesn't change authority.
	plan.Paths[0][1].Tag = "peer-b"
	if err := a.StartOrReloadService(context.Background(), ventoQADaemonConfig, nil); err != nil {
		t.Fatal(err)
	}
	aConn, _ := ventoQADaemonHTTP(t, a.Instance(), context.Background(), origin.Listener.Addr().String(), true)
	aConn.Close()
	if _, err := a.SelectOutbound(context.Background(), &SelectOutboundRequest{GroupTag: "auto", OutboundTag: "peer-b"}); err != nil {
		t.Fatal(err)
	}
	ventoQADaemonHTTP(t, a.Instance(), context.Background(), origin.Listener.Addr().String(), false)
	ordinary := NewStartedService(ventoQADaemonOptions(t, context.Background()))
	defer ordinary.Close()
	defer ordinary.CloseService()
	if err := ordinary.StartOrReloadService(context.Background(), ventoQADaemonConfig, nil); err != nil {
		t.Fatal(err)
	}
	first := ordinary.Instance()
	if err := ordinary.StartOrReloadService(context.Background(), ventoQADaemonConfig, nil); err != nil {
		t.Fatal(err)
	}
	if ordinary.Instance() == nil || ordinary.Instance() == first {
		t.Fatal("normal reload broken")
	}
	if _, err := ordinary.SelectOutbound(context.Background(), &SelectOutboundRequest{GroupTag: "auto", OutboundTag: "peer-b"}); err != nil {
		t.Fatal(err)
	}
	normal, _ := ventoQADaemonHTTP(t, ordinary.Instance(), context.Background(), origin.Listener.Addr().String(), true)
	normal.Close()
	if hits.Load() != 2 {
		t.Fatal("wrong origin count")
	}
	fmt.Println("VENTO_QA_DAEMON_PASS immutable_plan=1 denied_payload=0 unscoped_reload=1 unscoped_http204=1")
}

// Hold an actual built instance, not a stand-in, before upstream can publish or start it.
func TestVentoQADaemonHeldStartupRetirement(t *testing.T) {
	for _, mode := range []string{"request", "parent", "explicit-close"} {
		t.Run(mode, func(t *testing.T) {
			var hits atomic.Int32
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(204) }))
			defer origin.Close()
			sibling := ventoQANewDaemon(t, ventoQADaemonConfig)
			if err := sibling.StartOrReloadService(context.Background(), ventoQADaemonConfig, nil); err != nil {
				t.Fatal(err)
			}
			siblingInstance := sibling.Instance()
			parent, parentCancel := context.WithCancel(context.Background())
			defer parentCancel()
			request, requestCancel := context.WithCancel(context.Background())
			defer requestCancel()
			s, err := newVentoQAScopedService(ventoQADaemonOptions(t, parent), ventoQADaemonPlan(ventoQADaemonConfig))
			if err != nil {
				t.Fatal(err)
			}
			entered, release := make(chan struct{}), make(chan struct{})
			var released atomic.Bool
			unblock := func() {
				if released.CompareAndSwap(false, true) {
					close(release)
				}
			}
			defer s.Close()
			defer unblock()
			s.ventoQA.beforePublish = func() { close(entered); <-release }
			result := make(chan error, 1)
			go func() { result <- s.StartOrReloadService(request, ventoQADaemonConfig, nil) }()
			select {
			case <-entered:
			case <-time.After(4 * time.Second):
				t.Fatal("actual instance creation did not reach hold")
			}
			if s.Instance() != nil {
				t.Fatal("held instance already published")
			}
			if err := s.StartOrReloadService(context.Background(), ventoQADaemonConfig, nil); !errors.Is(err, errVentoQALifecycle) {
				t.Fatal("concurrent activation accepted", err)
			}
			if err := s.CheckConfig(context.Background(), ventoQADaemonConfig); !errors.Is(err, errVentoQALifecycle) {
				t.Fatal("duplicate creation allowed", err)
			}
			if s.ventoQA.owner.Err() != nil {
				t.Fatal("duplicate activation retired active owner")
			}
			var closeResult chan error
			switch mode {
			case "request":
				requestCancel()
			case "parent":
				parentCancel()
			case "explicit-close":
				closeResult = make(chan error, 1)
				go func() { closeResult <- s.CloseService() }()
			}
			select {
			case <-s.ventoQA.owner.Done():
			case <-time.After(4 * time.Second):
				t.Fatal("owner not cancelled")
			}
			// Explicit Close must join actual held creation, not return prematurely.
			if closeResult != nil {
				select {
				case err := <-closeResult:
					t.Fatal("close returned before held instance was closed", err)
				default:
				}
			}
			if _, err := adapter.VentoQABindIngress(s.ctx, context.Background()); !errors.Is(err, adapter.ErrVentoTestSelectionDenied) {
				t.Fatal("retired owner accepted ingress", err)
			}
			unblock()
			select {
			case err := <-result:
				if !errors.Is(err, errVentoQALifecycle) {
					t.Fatal("cancelled start succeeded or had wrong result", err)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("startup not joined")
			}
			if closeResult != nil {
				select {
				case err := <-closeResult:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(4 * time.Second):
					t.Fatal("explicit close not joined")
				}
			}
			seen, closeErr := s.ventoQA.recordedClose()
			if !seen || closeErr != nil || s.Instance() != nil {
				t.Fatal("no actual clean close witness", seen, closeErr)
			}
			if err := s.StartOrReloadService(context.Background(), ventoQADaemonConfig, nil); !errors.Is(err, errVentoQALifecycle) {
				t.Fatal("retired service reused", err)
			}
			if hits.Load() != 0 {
				t.Fatal("unexpected payload before sibling check")
			}
			flow, _ := ventoQADaemonHTTP(t, siblingInstance, context.Background(), origin.Listener.Addr().String(), true)
			flow.Close()
			if sibling.Instance() != siblingInstance || hits.Load() != 1 {
				t.Fatal("sibling connection failed")
			}
			fmt.Printf("VENTO_QA_DAEMON_HELD_PASS mode=%s late_closed=1 no_publish=1 second_denied=1 check_denied=1 sibling204=1 denied_payload=0\n", mode)
		})
	}
}
