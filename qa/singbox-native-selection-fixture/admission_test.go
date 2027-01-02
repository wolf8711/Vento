package group

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type ventoQANode struct {
	tag, typ string
	tcp, udp atomic.Int32
}

func (n *ventoQANode) Tag() string            { return n.tag }
func (n *ventoQANode) Type() string           { return n.typ }
func (n *ventoQANode) Network() []string      { return []string{N.NetworkTCP, N.NetworkUDP} }
func (n *ventoQANode) Dependencies() []string { return nil }
func (n *ventoQANode) DialContext(ctx context.Context, network string, d M.Socksaddr) (net.Conn, error) {
	n.tcp.Add(1)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// Real loopback stream, with one exact payload echoed.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	client, err := (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		return nil, err
	}
	peer, err := listener.Accept()
	if err != nil {
		client.Close()
		return nil, err
	}
	go func() {
		defer peer.Close()
		_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
		b := make([]byte, 4)
		if _, e := io.ReadFull(peer, b); e == nil {
			_, _ = peer.Write(b)
		}
	}()
	return client, nil
}
func (n *ventoQANode) ListenPacket(ctx context.Context, d M.Socksaddr) (net.PacketConn, error) {
	n.udp.Add(1)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return net.ListenPacket("udp4", "127.0.0.1:0")
}
func ventoQASelector(tag string, node adapter.Outbound) *Selector {
	s := &Selector{Adapter: outbound.NewAdapter(C.TypeSelector, tag, nil, []string{node.Tag()}), interruptGroup: interrupt.NewGroup()}
	s.selected.Store(node)
	return s
}
func ventoQAMember(n adapter.Outbound) adapter.VentoTestMember {
	return adapter.VentoTestMember{Tag: n.Tag(), Type: n.Type()}
}
func ventoQATCP(t *testing.T, s adapter.Outbound, ctx context.Context) {
	t.Helper()
	c, err := s.DialContext(ctx, N.NetworkTCP, M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, e := c.Write([]byte("QA42")); e != nil || n != 4 {
		t.Fatalf("write %d %v", n, e)
	}
	b := make([]byte, 4)
	if _, e := io.ReadFull(c, b); e != nil || string(b) != "QA42" {
		t.Fatalf("payload %q %v", b, e)
	}
}
func ventoQAUDP(t *testing.T, s adapter.Outbound, ctx context.Context) {
	t.Helper()
	p, err := s.ListenPacket(ctx, M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_ = p.SetDeadline(time.Now().Add(2 * time.Second))
	_ = peer.SetDeadline(time.Now().Add(2 * time.Second))
	if n, e := p.WriteTo([]byte("U42"), peer.LocalAddr()); e != nil || n != 3 {
		t.Fatalf("write %d %v", n, e)
	}
	b := make([]byte, 16)
	n, from, e := peer.ReadFrom(b)
	if e != nil || string(b[:n]) != "U42" {
		t.Fatalf("payload %q %v", b[:n], e)
	}
	if _, e = peer.WriteTo(b[:n], from); e != nil {
		t.Fatal(e)
	}
	n, _, e = p.ReadFrom(b)
	if e != nil || string(b[:n]) != "U42" {
		t.Fatalf("echo %q %v", b[:n], e)
	}
}
func ventoQADenied(t *testing.T, s adapter.Outbound, ctx context.Context) {
	t.Helper()
	if c, e := s.DialContext(ctx, N.NetworkTCP, M.Socksaddr{}); !errors.Is(e, adapter.ErrVentoTestSelectionDenied) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("TCP expected denied, got %v", e)
	}
	if p, e := s.ListenPacket(ctx, M.Socksaddr{}); !errors.Is(e, adapter.ErrVentoTestSelectionDenied) {
		if p != nil {
			p.Close()
		}
		t.Fatalf("UDP expected denied, got %v", e)
	}
}
func TestVentoQAScopedSelector(t *testing.T) {
	a := &ventoQANode{tag: "a", typ: "socks"}
	b := &ventoQANode{tag: "b", typ: "socks"}
	wrong := &ventoQANode{tag: "a", typ: "http"}
	s := ventoQASelector("root", a)
	members := []adapter.VentoTestMember{ventoQAMember(a)}
	scope := adapter.NewVentoTestScope(members)
	members[0] = ventoQAMember(b) // assert the scope freezes its input
	ctx := scope.Context(context.Background())
	ventoQATCP(t, s, ctx)
	ventoQAUDP(t, s, ctx)
	s.selected.Store(b)
	ventoQADenied(t, s, ctx)
	s.selected.Store(wrong)
	ventoQADenied(t, s, ctx)
	if b.tcp.Load()+b.udp.Load()+wrong.tcp.Load()+wrong.udp.Load() != 0 {
		t.Fatal("denied member reached")
	}
	s.selected.Store(a)
	scope.Retire()
	ventoQADenied(t, s, ctx)
	sibling := adapter.NewVentoTestScope([]adapter.VentoTestMember{ventoQAMember(a)})
	ventoQATCP(t, s, sibling.Context(context.Background()))
	ventoQATCP(t, s, context.Background()) // unscoped legacy behavior
	if a.tcp.Load() != 3 || a.udp.Load() != 1 {
		t.Fatalf("unexpected allowed calls tcp=%d udp=%d", a.tcp.Load(), a.udp.Load())
	}
	fmt.Println("VENTO_QA_SELECTION_PASS selector allowed_tcp=3 allowed_udp=1 denied_calls=0 input_frozen=1 sibling=1")
}
func TestVentoQAScopedNestedAndDirect(t *testing.T) {
	a := &ventoQANode{tag: "leaf", typ: "socks"}
	good := ventoQASelector("good", a)
	other := ventoQASelector("other", a)
	outer := ventoQASelector("root", good)
	scope := adapter.NewVentoTestScope([]adapter.VentoTestMember{ventoQAMember(good), ventoQAMember(a)})
	ctx := scope.Context(context.Background())
	ventoQATCP(t, outer, ctx)
	ventoQAUDP(t, outer, ctx)
	outer.selected.Store(other)
	ventoQADenied(t, outer, ctx)
	outer.selected.Store(a)
	ventoQADenied(t, outer, ctx)
	if a.tcp.Load() != 1 || a.udp.Load() != 1 {
		t.Fatal("wrong resolved path reached leaf")
	}
	direct := &ventoQANode{tag: "direct", typ: "direct"}
	outer.selected.Store(direct)
	leafScope := adapter.NewVentoTestScope([]adapter.VentoTestMember{ventoQAMember(a)})
	ventoQADenied(t, outer, leafScope.Context(context.Background()))
	sub := adapter.ContextWithChainDirect(leafScope.Context(context.Background()), a)
	ventoQATCP(t, outer, sub)
	ventoQAUDP(t, outer, sub)
	implicit := adapter.NewVentoTestScope([]adapter.VentoTestMember{ventoQAMember(direct)})
	ventoQADenied(t, outer, implicit.Context(context.Background()))
	explicit := ventoQAMember(direct)
	explicit.AllowDirect = true
	directScope := adapter.NewVentoTestScope([]adapter.VentoTestMember{explicit})
	ventoQATCP(t, outer, directScope.Context(context.Background()))
	if a.tcp.Load() != 2 || a.udp.Load() != 2 || direct.tcp.Load() != 1 || direct.udp.Load() != 0 {
		t.Fatal("unexpected substitution/explicit direct calls")
	}
	fmt.Println("VENTO_QA_SELECTION_PASS nested_path=1 substitution=1 implicit_direct_blocked=1 explicit_direct=1")
}
func TestVentoQAScopedOrderedRetry(t *testing.T) {
	a := newFailoverNode("a", 0)
	b := newFailoverNode("b", 0)
	g, policy := newOrderedTestGroup(t, a, b)
	tick(t, g)
	muteComplaints(g)
	resetDials(a, b)
	memberA, memberB := ventoQAMember(a), ventoQAMember(b)
	if memberA.Type == "direct" {
		memberA.AllowDirect = true
	}
	if memberB.Type == "direct" {
		memberB.AllowDirect = true
	}
	deny := adapter.NewVentoTestScope([]adapter.VentoTestMember{memberA})
	if c, ok := policy.dialFailed(deny.Context(context.Background()), N.NetworkTCP, M.Socksaddr{}, a, errors.New("open failed"), rrPick{}); ok {
		c.Close()
		t.Fatal("disallowed retry opened")
	}
	assertDials(t, b, 0)
	allow := adapter.NewVentoTestScope([]adapter.VentoTestMember{memberA}, []adapter.VentoTestMember{memberB})
	c, ok := policy.dialFailed(allow.Context(context.Background()), N.NetworkTCP, M.Socksaddr{}, a, errors.New("open failed"), rrPick{})
	if !ok {
		t.Fatal("allowed retry failed")
	}
	c.Close()
	assertDials(t, b, 1)
	allow.Retire()
	if c, ok = policy.dialFailed(allow.Context(context.Background()), N.NetworkTCP, M.Socksaddr{}, a, errors.New("open failed"), rrPick{}); ok {
		c.Close()
		t.Fatal("retired retry opened")
	}
	assertDials(t, b, 1)
	assertOrdered(t, g, a)
	fmt.Println("VENTO_QA_SELECTION_PASS ordered_retry allowed=1 denied_calls=0 retired_calls=0")
}

type ventoQALateNode struct {
	ventoQANode
	entered   chan struct{}
	cancelled chan struct{}
	release   chan struct{}
	peer      net.Conn
}

func (n *ventoQALateNode) DialContext(ctx context.Context, network string, d M.Socksaddr) (net.Conn, error) {
	n.tcp.Add(1)
	close(n.entered)
	<-ctx.Done()
	close(n.cancelled)
	<-n.release
	conn, peer := net.Pipe()
	n.peer = peer
	return conn, nil // deliberate non-cooperative success after cancellation
}
func TestVentoQAScopedActualOpenRetirement(t *testing.T) {
	a := &ventoQANode{tag: "a", typ: "socks"}
	b := &ventoQANode{tag: "b", typ: "socks"}
	selector := ventoQASelector("root", a)
	scope := adapter.NewVentoTestScope([]adapter.VentoTestMember{ventoQAMember(a)})
	sibling := adapter.NewVentoTestScope([]adapter.VentoTestMember{ventoQAMember(a)})
	ctx := scope.Context(context.Background())

	// Resolution was valid, but the exact object at the actual open differs.
	admitted, resolved, err := adapter.ResolveChainLeaf(ctx, a)
	if err != nil || resolved != a {
		t.Fatal("resolve", err)
	}
	if c, err := adapter.VentoQADial(admitted, b, N.NetworkTCP, M.Socksaddr{}); !errors.Is(err, adapter.ErrVentoTestSelectionDenied) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("mismatched leaf dial %v", err)
	}
	if p, err := adapter.VentoQAListenPacket(admitted, b, M.Socksaddr{}); !errors.Is(err, adapter.ErrVentoTestSelectionDenied) {
		if p != nil {
			p.Close()
		}
		t.Fatalf("mismatched packet leaf %v", err)
	}
	tcp, err := selector.DialContext(ctx, N.NetworkTCP, M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := selector.ListenPacket(ctx, M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	independent, err := selector.DialContext(sibling.Context(context.Background()), N.NetworkTCP, M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer independent.Close()
	scope.Retire()
	if _, err = tcp.Write([]byte("NO42")); err == nil {
		t.Fatal("retired TCP remained usable")
	}
	if _, err = udp.WriteTo([]byte("NO"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}); err == nil {
		t.Fatal("retired UDP remained usable")
	}
	if c, err := adapter.VentoQADial(admitted, a, N.NetworkTCP, M.Socksaddr{}); !errors.Is(err, adapter.ErrVentoTestSelectionDenied) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("resolved before retirement, actual open %v", err)
	}
	_ = independent.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = independent.Write([]byte("QA42")); err != nil {
		t.Fatal("sibling stopped", err)
	}
	buf := make([]byte, 4)
	if _, err = io.ReadFull(independent, buf); err != nil || string(buf) != "QA42" {
		t.Fatal("sibling did not echo", err)
	}
	if b.tcp.Load()+b.udp.Load() != 0 || a.tcp.Load() != 2 || a.udp.Load() != 1 {
		t.Fatal("unexpected leaf calls")
	}
	fmt.Println("VENTO_QA_SELECTION_PASS actual_open stale_denied=1 mismatch_denied=2 active_tcp_udp_closed=2 sibling_echo=1")
}
func TestVentoQAScopedLateDial(t *testing.T) {
	late := &ventoQALateNode{ventoQANode: ventoQANode{tag: "late", typ: "socks"}, entered: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
	s := ventoQASelector("root", late)
	scope := adapter.NewVentoTestScope([]adapter.VentoTestMember{ventoQAMember(late)})
	ctx := scope.Context(context.Background())
	done := make(chan error, 1)
	go func() {
		c, e := s.DialContext(ctx, N.NetworkTCP, M.Socksaddr{})
		if c != nil {
			c.Close()
		}
		done <- e
	}()
	wait := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatal("witness timeout")
		}
	}
	wait(late.entered)
	scope.Retire()
	wait(late.cancelled)
	close(late.release)
	select {
	case err := <-done:
		if !errors.Is(err, adapter.ErrVentoTestSelectionDenied) {
			t.Fatalf("late result %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("late result hung")
	}
	if late.peer == nil {
		t.Fatal("late fixture did not produce socket")
	}
	defer late.peer.Close()
	_ = late.peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, e := late.peer.Read(make([]byte, 1)); n != 0 || e != io.EOF {
		t.Fatalf("late socket not closed: %d %v", n, e)
	}
	fmt.Println("VENTO_QA_SELECTION_PASS pending_cancel=1 late_result_closed=1 payload=0")
}

func TestVentoQAScopedActualURLTest(t *testing.T) {
	a := &ventoQANode{tag: "a", typ: "socks"}
	b := &ventoQANode{tag: "b", typ: "http"}
	g := &URLTestGroup{ctx: context.Background(), logger: logger.NOP(), outbounds: []adapter.Outbound{a, b}, history: urltest.NewHistoryStorage(), interruptGroup: interrupt.NewGroup()}
	policy := &orderedPolicy{g: g}
	g.policy = policy
	s := &URLTest{Adapter: outbound.NewAdapter(C.TypeURLTest, "root", []string{N.NetworkTCP, N.NetworkUDP}, []string{"a", "b"}), group: g, logger: logger.NOP()}
	scope := adapter.NewVentoTestScope([]adapter.VentoTestMember{ventoQAMember(a)})
	ctx := scope.Context(context.Background())
	ventoQATCP(t, s, ctx)
	ventoQAUDP(t, s, ctx)
	g.selectedOutboundTCP.Store(b)
	g.selectedOutboundUDP.Store(b)
	ventoQADenied(t, s, ctx)
	if a.tcp.Load() != 1 || a.udp.Load() != 1 || b.tcp.Load()+b.udp.Load() != 0 {
		t.Fatal("actual URLTest picked wrong leaf")
	}
	fmt.Println("VENTO_QA_SELECTION_PASS urltest_initial_tcp_udp=2 denied_leaf_calls=0")
}
func TestVentoQAScopedPenaltyRetry(t *testing.T) {
	dead := &penaltyDialNode{tag: "dead", typ: C.TypeVLESS, err: context.DeadlineExceeded}
	alive := &penaltyDialNode{tag: "alive", typ: C.TypeTrojan, addr: "server"}
	g := newPenaltyTestGroup(t, []*penaltyDialNode{dead, alive}, map[string]uint16{"dead": 10, "alive": 50})
	g.selectedOutboundTCP.Store(dead)
	denied := adapter.NewVentoTestScope([]adapter.VentoTestMember{ventoQAMember(dead)})
	if c, _, ok := g.penaltyFailoverDial(denied.Context(context.Background()), N.NetworkTCP, M.Socksaddr{}, dead, context.DeadlineExceeded); ok {
		c.Close()
		t.Fatal("disallowed penalty fallback opened")
	}
	if alive.dials != 0 || g.selectedOutboundTCP.Load() != adapter.Outbound(dead) {
		t.Fatal("false selection or denied dial")
	}
	allowed := adapter.NewVentoTestScope([]adapter.VentoTestMember{ventoQAMember(dead)}, []adapter.VentoTestMember{ventoQAMember(alive)})
	c, used, ok := g.penaltyFailoverDial(allowed.Context(context.Background()), N.NetworkTCP, M.Socksaddr{}, dead, context.DeadlineExceeded)
	if !ok || used != alive {
		t.Fatal("allowed penalty retry failed")
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 204 || alive.dials != 1 || g.selectedOutboundTCP.Load() != adapter.Outbound(alive) {
		t.Fatal("incorrect penalty retry witness")
	}
	fmt.Println("VENTO_QA_SELECTION_PASS penalty_retry denied_calls=0 allowed_calls=1 exact_http204=1")
}

type ventoQALatePacketNode struct {
	ventoQANode
	entered, cancelled, release chan struct{}
	packet                      net.PacketConn
}

func (n *ventoQALatePacketNode) ListenPacket(ctx context.Context, d M.Socksaddr) (net.PacketConn, error) {
	n.udp.Add(1)
	close(n.entered)
	<-ctx.Done()
	close(n.cancelled)
	<-n.release
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	n.packet = packet
	return packet, err
}
func TestVentoQAScopedLatePacket(t *testing.T) {
	late := &ventoQALatePacketNode{ventoQANode: ventoQANode{tag: "late", typ: "socks"}, entered: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
	s := ventoQASelector("root", late)
	scope := adapter.NewVentoTestScope([]adapter.VentoTestMember{ventoQAMember(late)})
	ctx := scope.Context(context.Background())
	done := make(chan error, 1)
	go func() {
		p, e := s.ListenPacket(ctx, M.Socksaddr{})
		if p != nil {
			p.Close()
		}
		done <- e
	}()
	wait := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatal("witness timeout")
		}
	}
	wait(late.entered)
	scope.Retire()
	wait(late.cancelled)
	close(late.release)
	select {
	case err := <-done:
		if !errors.Is(err, adapter.ErrVentoTestSelectionDenied) {
			t.Fatalf("late packet result %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("late packet result hung")
	}
	if late.packet == nil {
		t.Fatal("late fixture did not produce socket")
	}
	defer late.packet.Close()
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	if _, err = late.packet.WriteTo([]byte("NO"), peer.LocalAddr()); err == nil {
		t.Fatal("late UDP socket remained usable")
	}
	fmt.Println("VENTO_QA_SELECTION_PASS pending_udp_cancel=1 late_packet_closed=1 payload=0")
}
