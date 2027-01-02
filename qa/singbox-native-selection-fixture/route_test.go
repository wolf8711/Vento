package route

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	SBufio "github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type ventoQARouteLeaf struct {
	resolveNode
	typ, address string
	calls        atomic.Int32
}

func (o *ventoQARouteLeaf) Type() string { return o.typ }
func (o *ventoQARouteLeaf) DialContext(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
	o.calls.Add(1)
	return (&net.Dialer{}).DialContext(ctx, network, o.address)
}
func (o *ventoQARouteLeaf) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	o.calls.Add(1)
	return (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
}

type ventoQARouteSelector struct{ resolveGroup }

func (o *ventoQARouteSelector) Type() string { return "selector" }

type ventoQARouteManager struct {
	adapter.OutboundManager
	leaf adapter.Outbound
}

func (m *ventoQARouteManager) Default() adapter.Outbound { return m.leaf }
func ventoQARouteMember(o adapter.Outbound, direct bool) adapter.VentoTestMember {
	return adapter.VentoTestMember{Tag: o.Tag(), Type: o.Type(), AllowDirect: direct}
}

// Actual pinned router -> static selector resolution -> ConnectionManager ->
// independent local HTTP witness. The router has no external rules or DNS.
func TestVentoQAScopedRouterStaticTCP(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(204) }))
	defer origin.Close()
	for _, mode := range []string{"wrong-path", "implicit-direct", "retired", "allowed", "explicit-direct", "unscoped", "owner-bound", "foreign-owner", "owner-retired", "owner-cancelled", "owner-explicit"} {
		typ := "socks"
		if mode == "implicit-direct" || mode == "explicit-direct" {
			typ = "direct"
		}
		leaf := &ventoQARouteLeaf{resolveNode: resolveNode{tag: "leaf"}, typ: typ, address: origin.Listener.Addr().String()}
		selector := &ventoQARouteSelector{resolveGroup{resolveNode{tag: "selector"}, leaf}}
		path := []adapter.VentoTestMember{ventoQARouteMember(selector, false), ventoQARouteMember(leaf, mode == "explicit-direct")}
		if mode == "wrong-path" {
			path[0].Tag = "different"
		}
		scope := adapter.NewVentoTestScope(path)
		if mode == "retired" {
			scope.Retire()
		}
		bg := context.Background()
		ctx, ownerCtx, clean := ventoQARouteContexts(bg, scope, path, mode)
		defer clean()
		logger := log.NewNOPFactory().NewLogger("vento-qa")
		manager := NewConnectionManager(service.ContextWithPtr(bg, urltest.NewHistoryStorage()), logger)
		router := &Router{ctx: ownerCtx, logger: logger, outbound: &ventoQARouteManager{leaf: selector}, connection: manager}
		client, server := net.Pipe()
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		_ = server.SetDeadline(time.Now().Add(2 * time.Second))
		finish := make(chan error, 1)
		baseline := hits.Load()
		go func() {
			router.RouteConnectionEx(ctx, server, adapter.InboundContext{Destination: M.ParseSocksaddr("fixture.invalid:443"), Domain: "fixture.invalid"}, N.OnceClose(func(err error) { finish <- err }))
		}()
		allow := mode == "allowed" || mode == "explicit-direct" || mode == "unscoped" || mode == "owner-bound" || mode == "owner-explicit"
		_, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: keep-alive\r\n\r\n")
		if !allow {
			select {
			case e := <-finish:
				if !errors.Is(e, adapter.ErrVentoTestSelectionDenied) {
					t.Fatalf("%s wrong result %v", mode, e)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("%s completion timeout", mode)
			}
			if leaf.calls.Load() != 0 || hits.Load() != baseline {
				t.Fatalf("%s denied route opened", mode)
			}
		} else {
			if err != nil {
				t.Fatalf("%s client request %v", mode, err)
			}
			resp, e := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: "GET"})
			if e != nil {
				t.Fatalf("%s response %v", mode, e)
			}
			resp.Body.Close()
			if resp.StatusCode != 204 || leaf.calls.Load() != 1 || hits.Load() != baseline+1 {
				t.Fatalf("%s wrong witness", mode)
			}
			if mode != "unscoped" {
				scope.Retire()
				select {
				case <-finish:
				case <-time.After(2 * time.Second):
					t.Fatalf("%s retired route did not terminate", mode)
				}
			}
		}
		client.Close()
		server.Close()
		scope.Retire()
		manager.CloseAll()
	}
	fmt.Println("VENTO_QA_ROUTE_PASS static_tcp allowed_http204=5 denied_before_dial=6 retired_closed=4 unscoped_control=1 owner_bound=2 foreign_rejected=1")
}

// Static UDP handoff with the real resolver, scoped wrapper and localhost
// socket. Not a complete router packet-flow test; that needs separate fixtures.
func TestVentoQAScopedRouterUDPChain(t *testing.T) {
	for _, allow := range []bool{false, true} {
		leaf := &ventoQARouteLeaf{resolveNode: resolveNode{tag: "udp-leaf"}, typ: "socks"}
		selector := &ventoQARouteSelector{resolveGroup{resolveNode{tag: "udp-selector"}, leaf}}
		path := []adapter.VentoTestMember{ventoQARouteMember(selector, false), ventoQARouteMember(leaf, false)}
		if !allow {
			path[1].Tag = "no"
		}
		scope := adapter.NewVentoTestScope(path)
		chain, err := resolveOutboundLx(selector, N.NetworkUDP)
		if err != nil {
			t.Fatal(err)
		}
		ctx, selected, err := adapter.VentoQABindRoute(scope.Context(context.Background()), chain)
		if !allow {
			if !errors.Is(err, adapter.ErrVentoTestSelectionDenied) || selected != nil || leaf.calls.Load() != 0 {
				t.Fatal("wrong denied handoff", err)
			}
			scope.Retire()
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		c, err := selected.ListenPacket(ctx, M.ParseSocksaddr("fixture.invalid:443"))
		if err != nil {
			t.Fatal(err)
		}
		peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			c.Close()
			t.Fatal(err)
		}
		_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err = c.WriteTo([]byte("QA-UP"), peer.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 16)
		n, from, err := peer.ReadFrom(b)
		if err != nil || string(b[:n]) != "QA-UP" {
			t.Fatal("wrong UDP peer witness", err)
		}
		if _, err = peer.WriteTo([]byte("QA-DOWN"), from); err != nil {
			t.Fatal(err)
		}
		n, _, err = c.ReadFrom(b)
		if err != nil || string(b[:n]) != "QA-DOWN" || leaf.calls.Load() != 1 {
			t.Fatal("wrong UDP client witness", err)
		}
		scope.Retire()
		if _, err = c.WriteTo([]byte("NO"), peer.LocalAddr()); err == nil {
			t.Fatal("retired UDP still usable")
		}
		c.Close()
		peer.Close()
	}
	fmt.Println("VENTO_QA_ROUTE_PASS static_udp_chain denied_before_open=1 actual_echo=1 retired_closed=1")
}

// Model the inbound packet-address translation a real TUN/proxy inbound does:
// reads supply the requested destination; replies go to the fixture client.
// Both directions still use real independent localhost UDP socket payloads.
type ventoQARoutePacketIngress struct {
	N.PacketConn
	target, client M.Socksaddr
}

func (p *ventoQARoutePacketIngress) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	_, err := p.PacketConn.ReadPacket(buffer)
	return p.target, err
}
func (p *ventoQARoutePacketIngress) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	return p.PacketConn.WritePacket(buffer, p.client)
}

// Actual pinned router -> static selector -> packet ConnectionManager copy
// loops; an independent UDP endpoint observes each payload and returns an echo.
func TestVentoQAScopedRouterStaticUDP(t *testing.T) {
	for _, mode := range []string{"wrong-path", "implicit-direct", "retired", "allowed", "explicit-direct", "unscoped", "owner-bound", "foreign-owner", "owner-retired", "owner-cancelled", "owner-explicit"} {
		func() {
			peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			inbound, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer inbound.Close()
			client, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
			_ = inbound.SetDeadline(time.Now().Add(2 * time.Second))
			_ = client.SetDeadline(time.Now().Add(2 * time.Second))
			typ := "socks"
			if mode == "implicit-direct" || mode == "explicit-direct" {
				typ = "direct"
			}
			leaf := &ventoQARouteLeaf{resolveNode: resolveNode{tag: "leaf"}, typ: typ}
			selector := &ventoQARouteSelector{resolveGroup{resolveNode{tag: "selector"}, leaf}}
			path := []adapter.VentoTestMember{ventoQARouteMember(selector, false), ventoQARouteMember(leaf, mode == "explicit-direct")}
			if mode == "wrong-path" {
				path[0].Tag = "wrong"
			}
			scope := adapter.NewVentoTestScope(path)
			defer scope.Retire()
			if mode == "retired" {
				scope.Retire()
			}
			bg := context.Background()
			ctx, ownerCtx, clean := ventoQARouteContexts(bg, scope, path, mode)
			defer clean()
			logger := log.NewNOPFactory().NewLogger("vento-qa-udp")
			manager := NewConnectionManager(service.ContextWithPtr(bg, urltest.NewHistoryStorage()), logger)
			defer manager.CloseAll()
			router := &Router{ctx: ownerCtx, logger: logger, outbound: &ventoQARouteManager{leaf: selector}, connection: manager}
			ingress := &ventoQARoutePacketIngress{PacketConn: SBufio.NewPacketConn(inbound), target: M.ParseSocksaddr(peer.LocalAddr().String()), client: M.ParseSocksaddr(client.LocalAddr().String())}
			// Queue a real payload before routing, including for denied cases.
			if _, err = client.WriteTo([]byte("ROUTED-UP"), inbound.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			finish := make(chan error, 1)
			router.RoutePacketConnectionEx(ctx, ingress, adapter.InboundContext{Destination: M.ParseSocksaddr("fixture.invalid:443"), Domain: "fixture.invalid"}, N.OnceClose(func(err error) { finish <- err }))
			allow := mode == "allowed" || mode == "explicit-direct" || mode == "unscoped" || mode == "owner-bound" || mode == "owner-explicit"
			if !allow {
				select {
				case e := <-finish:
					if !errors.Is(e, adapter.ErrVentoTestSelectionDenied) {
						t.Fatalf("%s wrong result %v", mode, e)
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("%s completion timeout", mode)
				}
				_ = peer.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
				b := make([]byte, 16)
				if _, _, err = peer.ReadFrom(b); err == nil || leaf.calls.Load() != 0 {
					t.Fatalf("%s denied route opened or payload leaked", mode)
				}
				return
			}
			b := make([]byte, 32)
			n, from, e := peer.ReadFrom(b)
			if e != nil || string(b[:n]) != "ROUTED-UP" {
				t.Fatalf("%s exact peer payload %q %v", mode, b[:n], e)
			}
			if _, e = peer.WriteTo([]byte("ROUTED-DOWN"), from); e != nil {
				t.Fatal(e)
			}
			n, _, e = client.ReadFrom(b)
			if e != nil || string(b[:n]) != "ROUTED-DOWN" || leaf.calls.Load() != 1 {
				t.Fatalf("%s exact client payload %q %v", mode, b[:n], e)
			}
			if mode != "unscoped" {
				scope.Retire()
				select {
				case <-finish:
				case <-time.After(2 * time.Second):
					t.Fatalf("%s retired UDP route did not terminate", mode)
				}
			}
		}()
	}
	fmt.Println("VENTO_QA_ROUTE_PASS static_udp full_router_echo=5 denied_before_open=6 retired_closed=4 unscoped_control=1 owner_bound=2 foreign_rejected=1")
}

// Stub rule uses the actual pinned matchRule action dispatch. It never
// produces external DNS data. Scoped early paths are explicitly unsupported
// in this QA fixture and must be denied before a resolver/detour is called.
type ventoQAEarlyRule struct {
	adapter.Rule
	action adapter.RuleAction
}

func (r *ventoQAEarlyRule) Match(*adapter.InboundContext) bool { return true }
func (r *ventoQAEarlyRule) Action() adapter.RuleAction         { return r.action }
func (r *ventoQAEarlyRule) String() string                     { return "local-early-fixture" }
func TestVentoQAScopedRouterEarlyPaths(t *testing.T) {
	for _, mode := range []string{"inbound-detour", "tun-dns", "rule-hijack", "rule-resolve"} {
		for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
			func() {
				bg := context.Background()
				scope := adapter.NewVentoTestScope([]adapter.VentoTestMember{{Tag: "ordinary", Type: "socks"}})
				defer scope.Retire()
				ctx := scope.Context(bg)
				logger := log.NewNOPFactory().NewLogger("vento-qa-early")
				// Nil inbound/DNS/connection managers deliberately fail if a forbidden
				// dispatch bypasses the scoped guard. No external traffic is possible.
				r := &Router{ctx: bg, logger: logger}
				metadata := adapter.InboundContext{Destination: M.ParseSocksaddr("fixture.invalid:443"), Domain: "fixture.invalid"}
				switch mode {
				case "inbound-detour":
					metadata.InboundDetour = "forbidden"
				case "tun-dns":
					metadata.InboundType = C.TypeTun
					metadata.Protocol = C.ProtocolDNS
				case "rule-hijack":
					r.rules = []adapter.Rule{&ventoQAEarlyRule{action: &R.RuleActionHijackDNS{}}}
				case "rule-resolve":
					r.rules = []adapter.Rule{&ventoQAEarlyRule{action: &R.RuleActionResolve{}}}
				}
				done := make(chan error, 1)
				callback := N.OnceClose(func(err error) { done <- err })
				if network == N.NetworkTCP {
					a, b := net.Pipe()
					defer a.Close()
					defer b.Close()
					r.RouteConnectionEx(ctx, b, metadata, callback)
				} else {
					p, err := net.ListenPacket("udp4", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					defer p.Close()
					r.RoutePacketConnectionEx(ctx, SBufio.NewPacketConn(p), metadata, callback)
				}
				select {
				case e := <-done:
					if !errors.Is(e, adapter.ErrVentoTestSelectionDenied) {
						t.Fatalf("%s %s unexpected result %v", mode, network, e)
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("%s %s no closure", mode, network)
				}
			}()
		}
	}
	if err := adapter.VentoQARejectEarlyRoute(context.Background()); err != nil {
		t.Fatal("unscoped control rejected", err)
	}
	fmt.Println("VENTO_QA_ROUTE_PASS early_paths tcp_udp_denied=8 unscoped_guard_unchanged=1")
}

// Provide a distinct owner scope and optionally a caller context with the same
// path but a foreign scope. A token must never be accepted by tag equality.
func ventoQARouteContexts(bg context.Context, scope *adapter.VentoTestScope, path []adapter.VentoTestMember, mode string) (context.Context, context.Context, func()) {
	flow, owner := scope.Context(bg), bg
	clean := func() {}
	switch mode {
	case "unscoped":
		flow = bg
	case "owner-bound":
		flow = bg
		owner = scope.Context(bg)
	case "owner-explicit":
		owner = scope.Context(bg)
	case "foreign-owner":
		foreign := adapter.NewVentoTestScope(path)
		flow = foreign.Context(bg)
		owner = scope.Context(bg)
		clean = foreign.Retire
	case "owner-retired":
		scope.Retire()
		flow = bg
		owner = scope.Context(bg)
	case "owner-cancelled":
		c, cancel := context.WithCancel(scope.Context(bg))
		cancel()
		owner = c
		flow = bg
	}
	return flow, owner, clean
}
