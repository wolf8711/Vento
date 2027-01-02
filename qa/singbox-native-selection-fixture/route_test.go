package route

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"github.com/sagernet/sing-box/common/dialer"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
func (o *ventoQARouteSelector) VentoQAAttachScopedConnection(c io.Closer) func() {
	return o.AttachConnection(c)
}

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
		if selected != leaf {
			t.Fatal("static outbound method set replaced")
		}
		c, err := adapter.VentoQAListenPacket(ctx, selected, M.ParseSocksaddr("fixture.invalid:443"))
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

// Model the native optional interfaces while retaining real TCP/UDP sockets.
// This witnesses the actual pinned ConnectionManager branch dispatch, not
// real protocol handshakes or Android TUN.
type ventoQAParallelLeaf struct {
	ventoQARouteLeaf
	parallelTCP, parallelUDP, serialUDP atomic.Int32
	hold, entered                       chan struct{}
	returned                            chan net.Conn
}

var _ dialer.ParallelNetworkDialer = (*ventoQAParallelLeaf)(nil)

func (o *ventoQAParallelLeaf) DialParallel(ctx context.Context, network string, destination M.Socksaddr, addresses []netip.Addr) (net.Conn, error) {
	return o.DialParallelNetwork(ctx, network, destination, addresses, nil, 0)
}
func (o *ventoQAParallelLeaf) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, _ []netip.Addr, _ *C.NetworkStrategy, _ time.Duration) (net.Conn, error) {
	if network == N.NetworkTCP {
		o.parallelTCP.Add(1)
	} else {
		o.parallelUDP.Add(1)
	}
	if o.hold != nil {
		close(o.entered)
		<-o.hold
		ctx = context.Background()
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, network, destination.String())
	if o.returned != nil {
		o.returned <- conn
	}
	return conn, err
}
func (o *ventoQAParallelLeaf) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, _ []netip.Addr, _ *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	o.serialUDP.Add(1)
	c, e := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	return c, destination.Addr, e
}

type ventoQADestinationLeaf struct {
	ventoQARouteLeaf
	destinationUDP atomic.Int32
}

var _ dialer.PacketDialerWithDestination = (*ventoQADestinationLeaf)(nil)

func (o *ventoQADestinationLeaf) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	o.destinationUDP.Add(1)
	c, e := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	return c, destination.Addr, e
}

func TestVentoQAScopedRouterOptionalTCP(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); w.WriteHeader(204) }))
	defer origin.Close()
	for _, mode := range []string{"allowed", "wrong-path", "held-retired"} {
		t.Run(mode, func(t *testing.T) {
			leaf := &ventoQAParallelLeaf{ventoQARouteLeaf: ventoQARouteLeaf{resolveNode: resolveNode{tag: "optional"}, typ: "socks"}}
			path := []adapter.VentoTestMember{ventoQARouteMember(leaf, false)}
			if mode == "wrong-path" {
				path[0].Tag = "wrong"
			}
			scope := adapter.NewVentoTestScope(path)
			defer scope.Retire()
			ctx, selected, err := adapter.VentoQABindRoute(scope.Context(context.Background()), []adapter.Outbound{leaf})
			if mode == "wrong-path" {
				if !errors.Is(err, adapter.ErrVentoTestSelectionDenied) || selected != nil || leaf.parallelTCP.Load() != 0 || leaf.calls.Load() != 0 {
					t.Fatal("wrong path dispatched")
				}
				return
			}
			if err != nil || selected != leaf {
				t.Fatal("concrete optional outbound lost", err)
			}
			if mode == "held-retired" {
				leaf.hold = make(chan struct{})
				leaf.entered = make(chan struct{})
				leaf.returned = make(chan net.Conn, 1)
				defer func() {
					select {
					case <-leaf.hold:
					default:
						close(leaf.hold)
					}
				}()
			}
			manager := NewConnectionManager(service.ContextWithPtr(context.Background(), urltest.NewHistoryStorage()), log.NewNOPFactory().NewLogger("optional"))
			defer manager.CloseAll()
			client, in := net.Pipe()
			defer client.Close()
			defer in.Close()
			client.SetDeadline(time.Now().Add(2 * time.Second))
			in.SetDeadline(time.Now().Add(2 * time.Second))
			finish := make(chan error, 1)
			before := hits.Load()
			go manager.NewConnection(ctx, selected, in, adapter.InboundContext{Destination: M.ParseSocksaddr(origin.Listener.Addr().String()), DestinationAddresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}, N.OnceClose(func(err error) { finish <- err }))
			if mode == "held-retired" {
				select {
				case <-leaf.entered:
				case <-time.After(2 * time.Second):
					t.Fatal("optional method not entered")
				}
				scope.Retire()
				close(leaf.hold)
				select {
				case c := <-leaf.returned:
					if c == nil {
						t.Fatal("fixture did not return real late socket")
					}
				case <-time.After(2 * time.Second):
					t.Fatal("late result not returned")
				}
				select {
				case e := <-finish:
					if !errors.Is(e, adapter.ErrVentoTestSelectionDenied) {
						t.Fatal("late result accepted", e)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("late socket not closed")
				}
				if hits.Load() != before || leaf.parallelTCP.Load() != 1 || leaf.calls.Load() != 0 {
					t.Fatal("late payload or fallback")
				}
				return
			}
			if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: local-fixture\r\nConnection: keep-alive\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: "GET"})
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 204 || hits.Load() != before+1 || leaf.parallelTCP.Load() != 1 || leaf.calls.Load() != 0 {
				t.Fatal("wrong optional TCP dispatch")
			}
			scope.Retire()
			select {
			case <-finish:
			case <-time.After(2 * time.Second):
				t.Fatal("optional TCP not retired")
			}
		})
	}
	fmt.Println("VENTO_QA_OPTIONAL_ROUTE_PASS tcp_parallel=1 late_closed=1 wrong_before_dial=1 fallback=0")
}

func TestVentoQAScopedRouterOptionalUDP(t *testing.T) {
	for _, mode := range []string{"parallel-connected", "parallel-packet", "destination-packet"} {
		t.Run(mode, func(t *testing.T) {
			peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			in, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			client, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			for _, c := range []net.PacketConn{peer, in, client} {
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			}
			parallel := &ventoQAParallelLeaf{ventoQARouteLeaf: ventoQARouteLeaf{resolveNode: resolveNode{tag: "optional"}, typ: "socks"}}
			dest := &ventoQADestinationLeaf{ventoQARouteLeaf: ventoQARouteLeaf{resolveNode: resolveNode{tag: "optional"}, typ: "socks"}}
			var leaf adapter.Outbound = parallel
			if mode == "destination-packet" {
				leaf = dest
			}
			scope := adapter.NewVentoTestScope([]adapter.VentoTestMember{ventoQARouteMember(leaf, false)})
			defer scope.Retire()
			ctx, selected, err := adapter.VentoQABindRoute(scope.Context(context.Background()), []adapter.Outbound{leaf})
			if err != nil || selected != leaf {
				t.Fatal("optional outbound lost", err)
			}
			manager := NewConnectionManager(service.ContextWithPtr(context.Background(), urltest.NewHistoryStorage()), log.NewNOPFactory().NewLogger("optional-udp"))
			defer manager.CloseAll()
			target := M.ParseSocksaddr(peer.LocalAddr().String())
			ingress := &ventoQARoutePacketIngress{PacketConn: SBufio.NewPacketConn(in), target: target, client: M.ParseSocksaddr(client.LocalAddr().String())}
			metadata := adapter.InboundContext{Destination: target, UDPConnect: mode == "parallel-connected"}
			if mode != "destination-packet" {
				metadata.DestinationAddresses = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
			}
			finish := make(chan error, 1)
			manager.NewPacketConnection(ctx, selected, ingress, metadata, N.OnceClose(func(err error) { finish <- err }))
			if _, err = client.WriteTo([]byte("OPTIONAL-UP"), in.LocalAddr()); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 32)
			n, from, err := peer.ReadFrom(b)
			if err != nil || string(b[:n]) != "OPTIONAL-UP" {
				t.Fatal("peer", err, string(b[:n]))
			}
			if _, err = peer.WriteTo([]byte("OPTIONAL-DOWN"), from); err != nil {
				t.Fatal(err)
			}
			n, _, err = client.ReadFrom(b)
			if err != nil || string(b[:n]) != "OPTIONAL-DOWN" {
				t.Fatal("client", err, string(b[:n]))
			}
			counts := map[string]int32{"parallel-connected": parallel.parallelUDP.Load(), "parallel-packet": parallel.serialUDP.Load(), "destination-packet": dest.destinationUDP.Load()}
			if counts[mode] != 1 || parallel.parallelUDP.Load()+parallel.serialUDP.Load()+dest.destinationUDP.Load() != 1 || parallel.calls.Load()+dest.calls.Load() != 0 {
				t.Fatal("wrong UDP method", counts)
			}
			scope.Retire()
			select {
			case <-finish:
			case <-time.After(2 * time.Second):
				t.Fatal("optional packet not retired")
			}
		})
	}
	fmt.Println("VENTO_QA_OPTIONAL_ROUTE_PASS udp_connected=1 udp_parallel_packet=1 udp_destination=1 exact_echo=3 retired=3 fallback=0")
}

// Direct PreMatch and DNS packet callbacks enter before normal Router
// connection admission. The scoped fixture must not open these independent
// paths. This is intentionally a fail-closed QA policy, not production DNS.
func TestVentoQAScopedRouterPreMatchDispatch(t *testing.T) {
	bg := context.Background()
	scope := adapter.NewVentoTestScope([]adapter.VentoTestMember{{Tag: "ordinary", Type: "socks"}})
	defer scope.Retire()
	ctx, cancel := context.WithCancel(scope.Context(bg))
	defer cancel()
	logger := log.NewNOPFactory().NewLogger("vento-qa-prematch")
	router := &Router{ctx: ctx, logger: logger, rules: []adapter.Rule{&ventoQAEarlyRule{action: &R.RuleActionHijackDNS{}}}}
	meta := adapter.InboundContext{Destination: M.ParseSocksaddr("fixture.invalid:53"), Domain: "fixture.invalid"}
	meta.Network = N.NetworkUDP
	plainRouter := &Router{ctx: bg, logger: logger, rules: router.rules}
	if got := plainRouter.PreMatch(meta, nil).Action; got != adapter.PreMatchHijackDNS {
		t.Fatalf("ordinary DNS pre-match changed: %v", got)
	}
	for _, protocol := range []string{N.NetworkTCP, N.NetworkUDP} {
		meta.Network = protocol
		if got := router.PreMatch(meta, nil).Action; got != adapter.PreMatchContinue {
			t.Fatalf("scoped %s selected fast path %v", protocol, got)
		}
	}
	meta.Network = N.NetworkICMP
	if got := router.PreMatch(meta, nil).Action; got != adapter.PreMatchDrop {
		t.Fatalf("scoped ICMP selected unsupported path %v", got)
	}
	// Valid wire-format A query: example.test. Nil DNS/semaphore/writer
	// are deliberate sentinels. An accidental real dispatch would panic.
	query := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1}
	meta.Network = N.NetworkUDP
	router.HijackDNSPacket(bg, query, nil, meta)
	router.HijackDNSPacket(ctx, query, nil, meta)
	foreign := adapter.NewVentoTestScope([]adapter.VentoTestMember{{Tag: "ordinary", Type: "socks"}})
	defer foreign.Retire()
	router.HijackDNSPacket(foreign.Context(bg), query, nil, meta)
	plainRouter.HijackDNSPacket(ctx, query, nil, meta)
	cancel()
	if got := router.PreMatch(meta, nil).Action; got != adapter.PreMatchDrop {
		t.Fatalf("cancelled owner accepted: %v", got)
	}
	retiredRouter := &Router{ctx: scope.Context(bg), logger: logger}
	scope.Retire()
	if got := retiredRouter.PreMatch(meta, nil).Action; got != adapter.PreMatchDrop {
		t.Fatalf("retired owner accepted: %v", got)
	}
	retiredRouter.HijackDNSPacket(bg, query, nil, meta)
	t.Log("VENTO_QA_PREMATCH_PASS unscoped_hijack=1 scoped_continue=2 dropped=3 direct_dns_denied=5")
}
