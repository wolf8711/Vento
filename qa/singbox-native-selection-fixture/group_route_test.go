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
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing/common/buf"
	SBufio "github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type ventoQARouteRawNode struct {
	ventoQANode
	tcpRaw atomic.Pointer[net.TCPConn]
	udpRaw atomic.Pointer[net.UDPConn]
}

func (n *ventoQARouteRawNode) DialContext(ctx context.Context, network string, d M.Socksaddr) (net.Conn, error) {
	n.tcp.Add(1)
	c, e := (&net.Dialer{}).DialContext(ctx, "tcp4", d.String())
	if e != nil {
		return nil, e
	}
	raw := c.(*net.TCPConn)
	n.tcpRaw.Store(raw)
	return raw, nil
}
func (n *ventoQARouteRawNode) ListenPacket(ctx context.Context, d M.Socksaddr) (net.PacketConn, error) {
	n.udp.Add(1)
	p, e := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if e != nil {
		return nil, e
	}
	raw := p.(*net.UDPConn)
	n.udpRaw.Store(raw)
	return raw, nil
}
func ventoQAActualRoutedURLTest(a, b adapter.Outbound, selected adapter.Outbound) *URLTest {
	g := &URLTestGroup{ctx: context.Background(), logger: logger.NOP(), outbounds: []adapter.Outbound{a, b}, history: urltest.NewHistoryStorage(), interruptGroup: interrupt.NewGroup()}
	g.policy = &orderedPolicy{g: g}
	g.selectedOutboundTCP.Store(selected)
	g.selectedOutboundUDP.Store(selected)
	return &URLTest{Adapter: outbound.NewAdapter(C.TypeURLTest, "root", []string{N.NetworkTCP, N.NetworkUDP}, []string{a.Tag(), b.Tag()}), group: g, logger: logger.NOP()}
}
func ventoQARawChain(v any, raw any) bool {
	for i := 0; i < 8; i++ {
		switch p := v.(type) {
		case *net.TCPConn:
			return p == raw
		case *net.UDPConn:
			return p == raw
		}
		up, ok := v.(interface{ Upstream() any })
		if !ok {
			return false
		}
		v = up.Upstream()
	}
	return false
}
func ventoQAWaitRoute(t *testing.T, done <-chan error, deny bool) {
	t.Helper()
	select {
	case e := <-done:
		if deny && !errors.Is(e, adapter.ErrVentoTestSelectionDenied) {
			t.Fatalf("wrong denied result: %v", e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("route did not close")
	}
}
func ventoQARouteRawFixture(t *testing.T, wrong bool) (*ventoQARouteRawNode, *ventoQARouteRawNode, *URLTest, *adapter.VentoTestScope, context.Context) {
	t.Helper()
	a := &ventoQARouteRawNode{ventoQANode: ventoQANode{tag: "a", typ: "socks"}}
	b := &ventoQARouteRawNode{ventoQANode: ventoQANode{tag: "b", typ: "http"}}
	var picked adapter.Outbound = a
	if wrong {
		picked = b
	}
	g := ventoQAActualRoutedURLTest(a, b, picked)
	scope := adapter.NewVentoTestScope([]adapter.VentoTestMember{ventoQAMember(g), ventoQAMember(a)})
	t.Cleanup(scope.Retire)
	ctx, selected, err := adapter.VentoQABindRoute(scope.Context(context.Background()), []adapter.Outbound{g})
	if err != nil || selected != g {
		t.Fatal("pinned group method set not preserved", err)
	}
	return a, b, g, scope, ctx
}
func ventoQALocalTCP(t *testing.T) (net.Listener, <-chan net.Conn) {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	c := make(chan net.Conn, 1)
	go func() {
		p, e := l.Accept()
		if e == nil {
			c <- p
		}
	}()
	return l, c
}
func ventoQAAccept(t *testing.T, c <-chan net.Conn) net.Conn {
	t.Helper()
	select {
	case p := <-c:
		return p
	case <-time.After(2 * time.Second):
		t.Fatal("peer accept timeout")
		return nil
	}
}
func ventoQALocalUDP(t *testing.T) net.PacketConn {
	t.Helper()
	p, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { p.Close() })
	p.SetDeadline(time.Now().Add(2 * time.Second))
	return p
}

func TestVentoQAScopedActualGroupRouteRaw(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			a, b, g, scope, ctx := ventoQARouteRawFixture(t, false)
			open, h, e := adapter.VentoQABeginRouteOpen(ctx, g)
			if e != nil || h == nil {
				t.Fatal("group route handle", e)
			}
			client, in := net.Pipe()
			defer client.Close()
			defer in.Close()
			done := make(chan error, 1)
			var remote io.Closer
			if network == "tcp" {
				l, accepted := ventoQALocalTCP(t)
				r, e := g.DialContext(open, N.NetworkTCP, M.ParseSocksaddr(l.Addr().String()))
				if e != nil {
					t.Fatal(e)
				}
				remote = r
				raw := a.tcpRaw.Load()
				if _, ok := r.(*interrupt.Conn); !ok || raw == nil || !ventoQARawChain(r, raw) {
					t.Fatal("actual interrupt wrapper/underlying TCP socket replaced")
				}
				peer := ventoQAAccept(t, accepted)
				defer peer.Close()
			} else {
				peer := ventoQALocalUDP(t)
				r, e := g.ListenPacket(open, M.ParseSocksaddr(peer.LocalAddr().String()))
				if e != nil {
					t.Fatal(e)
				}
				remote = r
				raw := a.udpRaw.Load()
				if _, ok := r.(*interrupt.PacketConn); !ok || raw == nil || !ventoQARawChain(r, raw) {
					t.Fatal("actual interrupt wrapper/underlying UDP socket replaced")
				}

			}
			onClose, e := h.Finish(open, remote, in, N.OnceClose(func(err error) { done <- err }), nil)
			if e != nil {
				t.Fatal("group finish", e)
			}
			// Normal route close and scope retirement independently own the raw leaf.
			if network == "tcp" {
				onClose(nil)
				ventoQAWaitRoute(t, done, false)
			} else {
				scope.Retire()
			}
			if network == "tcp" {
				if _, e := a.tcpRaw.Load().Write([]byte("NO")); e == nil {
					t.Fatal("normal close left TCP raw live")
				}
			} else {
				if _, e := a.udpRaw.Load().WriteTo([]byte("NO"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}); e == nil {
					t.Fatal("retirement left UDP raw live")
				}
			}
			client.SetReadDeadline(time.Now().Add(time.Second))
			if _, e = client.Read(make([]byte, 1)); e == nil {
				t.Fatal("ingress not closed")
			}
			if b.tcp.Load()+b.udp.Load() != 0 {
				t.Fatal("fallback opened")
			}
		})
	}
	fmt.Println("VENTO_QA_GROUP_RAW_PASS tcp_native=1 udp_native=1 interrupt_wrappers=2 normal_closed=1 retired_closed=1")
}

type ventoQAGroupPacketIngress struct {
	N.PacketConn
	target, client M.Socksaddr
}

func (p *ventoQAGroupPacketIngress) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	_, e := p.PacketConn.ReadPacket(b)
	return p.target, e
}
func (p *ventoQAGroupPacketIngress) WritePacket(b *buf.Buffer, _ M.Socksaddr) error {
	return p.PacketConn.WritePacket(b, p.client)
}

func TestVentoQAScopedActualGroupConnectionManager(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		for _, wrong := range []bool{false, true} {
			name := network + "-allowed"
			if wrong {
				name = network + "-denied"
			}
			t.Run(name, func(t *testing.T) {
				a, b, g, scope, ctx := ventoQARouteRawFixture(t, wrong)
				manager := route.NewConnectionManager(service.ContextWithPtr(context.Background(), urltest.NewHistoryStorage()), logger.NOP())
				defer manager.CloseAll()
				done := make(chan error, 1)
				callback := N.OnceClose(func(err error) { done <- err })
				if network == "tcp" {
					l, accepted := ventoQALocalTCP(t)
					client, in := net.Pipe()
					defer client.Close()
					defer in.Close()
					client.SetDeadline(time.Now().Add(2 * time.Second))
					in.SetDeadline(time.Now().Add(2 * time.Second))
					go manager.NewConnection(ctx, g, in, adapter.InboundContext{Destination: M.ParseSocksaddr(l.Addr().String())}, callback)
					if wrong {
						ventoQAWaitRoute(t, done, true)
						select {
						case p := <-accepted:
							p.Close()
							t.Fatal("denied TCP connected")
						default:
						}
					} else {
						if _, e := client.Write([]byte("GROUP-UP")); e != nil {
							t.Fatal(e)
						}
						peer := ventoQAAccept(t, accepted)
						defer peer.Close()
						peer.SetDeadline(time.Now().Add(2 * time.Second))
						bb := make([]byte, 8)
						if _, e := io.ReadFull(peer, bb); e != nil || string(bb) != "GROUP-UP" {
							t.Fatal("TCP upstream", e, string(bb))
						}
						if _, e := peer.Write([]byte("GROUP-DN")); e != nil {
							t.Fatal(e)
						}
						if _, e := io.ReadFull(client, bb); e != nil || string(bb) != "GROUP-DN" {
							t.Fatal("TCP reply", e, string(bb))
						}
						scope.Retire()
						ventoQAWaitRoute(t, done, false)
						if _, e := a.tcpRaw.Load().Write([]byte("NO")); e == nil {
							t.Fatal("TCP raw active after retire")
						}
					}
				} else {
					peer, inbound, client := ventoQALocalUDP(t), ventoQALocalUDP(t), ventoQALocalUDP(t)
					target := M.ParseSocksaddr(peer.LocalAddr().String())
					ingress := &ventoQAGroupPacketIngress{PacketConn: SBufio.NewPacketConn(inbound), target: target, client: M.ParseSocksaddr(client.LocalAddr().String())}
					if _, e := client.WriteTo([]byte("GROUP-UP"), inbound.LocalAddr()); e != nil {
						t.Fatal(e)
					}
					manager.NewPacketConnection(ctx, g, ingress, adapter.InboundContext{Destination: target}, callback)
					bb := make([]byte, 16)
					if wrong {
						ventoQAWaitRoute(t, done, true)
						peer.SetReadDeadline(time.Now().Add(25 * time.Millisecond))
						if _, _, e := peer.ReadFrom(bb); e == nil {
							t.Fatal("denied UDP payload")
						}
					} else {
						n, from, e := peer.ReadFrom(bb)
						if e != nil || string(bb[:n]) != "GROUP-UP" {
							t.Fatal("UDP upstream", e, string(bb[:n]))
						}
						if _, e := peer.WriteTo([]byte("GROUP-DN"), from); e != nil {
							t.Fatal(e)
						}
						n, _, e = client.ReadFrom(bb)
						if e != nil || string(bb[:n]) != "GROUP-DN" {
							t.Fatal("UDP reply", e, string(bb[:n]))
						}
						scope.Retire()
						ventoQAWaitRoute(t, done, false)
						if _, e := a.udpRaw.Load().WriteTo([]byte("NO"), from); e == nil {
							t.Fatal("UDP raw active after retire")
						}
					}
				}
				if b.tcp.Load()+b.udp.Load() != 0 || wrong && a.tcp.Load()+a.udp.Load() != 0 {
					t.Fatal("denied leaf opened")
				}
				if !wrong && a.tcp.Load()+a.udp.Load() != 1 {
					t.Fatal("wrong successful open count")
				}
			})
		}
	}
	fmt.Println("VENTO_QA_GROUP_MANAGER_PASS actual_tcp_udp=2 denied_before_leaf=2 retired=2")
}
