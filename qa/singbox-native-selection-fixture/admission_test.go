package group

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	C "github.com/sagernet/sing-box/constant"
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
func ventoQATCP(t *testing.T, s *Selector, ctx context.Context) {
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
func ventoQAUDP(t *testing.T, s *Selector, ctx context.Context) {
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
func ventoQADenied(t *testing.T, s *Selector, ctx context.Context) {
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
