package route

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	boxDNS "github.com/sagernet/sing-box/dns"
	DNStransport "github.com/sagernet/sing-box/dns/transport"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type ventoQAHijackDNSLeaf struct {
	adapter.Outbound
	endpoint         M.Socksaddr
	calls            atomic.Int32
	entered, release chan struct{}
	late             bool
}

func (*ventoQAHijackDNSLeaf) Tag() string            { return "same-leaf" }
func (*ventoQAHijackDNSLeaf) Type() string           { return "socks" }
func (*ventoQAHijackDNSLeaf) Network() []string      { return []string{N.NetworkTCP} }
func (*ventoQAHijackDNSLeaf) Dependencies() []string { return nil }
func (o *ventoQAHijackDNSLeaf) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	o.calls.Add(1)
	if destination != o.endpoint || network != N.NetworkTCP {
		return nil, errors.New("fixture endpoint mismatch")
	}
	if o.late {
		close(o.entered)
		<-o.release
		ctx = context.Background()
	}
	return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, o.endpoint.String())
}
func (*ventoQAHijackDNSLeaf) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("UDP unexpected")
}

type ventoQAHijackDNSManager struct {
	adapter.OutboundManager
	mu             sync.Mutex
	leaf, fallback adapter.Outbound
	defaults       atomic.Int32
}

func (m *ventoQAHijackDNSManager) Outbound(tag string) (adapter.Outbound, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.leaf, tag == "same-leaf" && m.leaf != nil
}
func (m *ventoQAHijackDNSManager) Default() adapter.Outbound { m.defaults.Add(1); return m.fallback }
func (m *ventoQAHijackDNSManager) set(leaf adapter.Outbound) {
	m.mu.Lock()
	m.leaf = leaf
	m.mu.Unlock()
}

type ventoQAHijackDNSPeer struct {
	listener                 net.Listener
	endpoint                 M.Socksaddr
	mode, label              string
	accepts, queries, closed atomic.Int32
	seen                     chan struct{}
	wg                       sync.WaitGroup
}

func newVentoQAHijackDNSPeer(t *testing.T, label, mode string) *ventoQAHijackDNSPeer {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &ventoQAHijackDNSPeer{listener: ln, endpoint: M.ParseSocksaddr(ln.Addr().String()), label: label, mode: mode, seen: make(chan struct{}, 8)}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			p.accepts.Add(1)
			p.wg.Add(1)
			go p.serve(conn)
		}
	}()
	t.Cleanup(func() { ln.Close(); p.wg.Wait() })
	return p
}
func (p *ventoQAHijackDNSPeer) serve(conn net.Conn) {
	defer p.wg.Done()
	defer p.closed.Add(1)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	var length [2]byte
	if _, e := io.ReadFull(conn, length[:]); e != nil {
		return
	}
	wireQuery := make([]byte, int(binary.BigEndian.Uint16(length[:])))
	if _, e := io.ReadFull(conn, wireQuery); e != nil {
		return
	}
	q := new(mDNS.Msg)
	if e := q.Unpack(wireQuery); e != nil {
		return
	}
	if q.Id != 500 || len(q.Question) != 1 || q.Question[0].Name != "same.fixture.invalid." || q.Question[0].Qtype != mDNS.TypeTXT {
		return
	}
	p.queries.Add(1)
	p.seen <- struct{}{}
	if p.mode == "held" {
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	r := new(mDNS.Msg)
	r.SetReply(q)
	r.Answer = []mDNS.RR{&mDNS.TXT{Hdr: mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeTXT, Class: mDNS.ClassINET, Ttl: 1}, Txt: []string{p.label}}}
	switch p.mode {
	case "wrong-id":
		r.Id++
	case "wrong-question":
		r.Question[0].Name = "other.invalid."
	case "wrong-type":
		r.Question[0].Qtype = mDNS.TypeA
	case "wrong-qr":
		r.Response = false
	case "malformed":
		_, _ = conn.Write([]byte{0, 3, 1, 2, 3})
		return
	}
	// Independent standard DNS encoder: do not use the transport under
	// test to generate its own peer's expected response. DNS TCP framing
	// is a two-byte network-order length followed by the packed message.
	wire, err := r.Pack()
	if err != nil {
		return
	}
	frame := make([]byte, 2+len(wire))
	binary.BigEndian.PutUint16(frame, uint16(len(wire)))
	copy(frame[2:], wire)
	if _, err = conn.Write(frame); err != nil {
		return
	}
	// A valid scoped exchange closes rather than leaving a pool socket. Count
	// unsolicited second requests on the same connection as well as new opens.
	for {
		_, e := DNStransport.ReadMessage(conn)
		if e != nil {
			return
		}
		p.queries.Add(1)
	}
}
func ventoQAHijackWaitPeer(t *testing.T, what string, fn func() bool) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for !fn() {
		if time.Now().After(until) {
			t.Fatalf("timeout waiting %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}
func ventoQAHijackDNSQuery() *mDNS.Msg {
	q := new(mDNS.Msg)
	q.SetQuestion("same.fixture.invalid.", mDNS.TypeTXT)
	q.Id = 500
	return q
}
func ventoQAHijackDNSSetup(t *testing.T, p *ventoQAHijackDNSPeer) (*DNStransport.TCPTransport, *adapter.VentoTestScope, *ventoQAHijackDNSLeaf, *ventoQAHijackDNSManager) {
	t.Helper()
	leaf := &ventoQAHijackDNSLeaf{endpoint: p.endpoint}
	manager := &ventoQAHijackDNSManager{leaf: leaf, fallback: leaf}
	scope := adapter.NewVentoTestScope([]adapter.VentoTestMember{{Tag: leaf.Tag(), Type: leaf.Type()}})
	transport := DNStransport.NewTCPRaw(boxDNS.NewTransportAdapter(C.DNSTypeTCP, "same-resolver", nil), dialer.NewDetour(manager, leaf.Tag(), false), p.endpoint)
	t.Cleanup(scope.Retire)
	t.Cleanup(transport.CloseIdleConnections)
	if err := transport.VentoQABindScope(scope, leaf); err != nil {
		t.Fatal(err)
	}
	return transport, scope, leaf, manager
}

func ventoQAScopedHijackFixture(t *testing.T, label, mode string, hold <-chan struct{}) (*Router, *ventoQAHijackGrant, *adapter.VentoTestScope, context.CancelFunc, *ventoQAHijackDNSPeer, *ventoQAHijackDNSLeaf, *ventoQAHijackDNSManager, *ventoQAHijackWriter, net.PacketConn, adapter.InboundContext) {
	t.Helper()
	p := newVentoQAHijackDNSPeer(t, label, mode)
	tr, s, leaf, m := ventoQAHijackDNSSetup(t, p)
	owner, cancel := context.WithCancel(s.Context(context.Background()))
	t.Cleanup(cancel)
	d, e := boxDNS.VentoQANewDNSRouterFixture(owner)
	if e != nil {
		t.Fatal(e)
	}
	src, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { src.Close() })
	dest, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { dest.Close() })
	w := &ventoQAHijackWriter{socket: src, entered: make(chan M.Socksaddr, 2), hold: hold}
	meta := adapter.InboundContext{Destination: M.ParseSocksaddr(dest.LocalAddr().String())}
	r, g, e := ventoQANewScopedHijack(owner, d, tr, w, meta.Destination)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		ctx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if !g.retire(ctx) {
			t.Error("grant failed cleanup")
		}
	})
	return r, g, s, cancel, p, leaf, m, w, dest, meta
}
func ventoQAScopedHijackWire(t *testing.T) []byte {
	b, e := ventoQAHijackDNSQuery().Pack()
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestVentoQAScopedHijackExactPeer(t *testing.T) {
	r, g, s, _, p, leaf, m, w, dest, meta := ventoQAScopedHijackFixture(t, "A", "normal", nil)
	r2, _, s2, _, p2, leaf2, m2, w2, dest2, meta2 := ventoQAScopedHijackFixture(t, "B", "normal", nil)
	wire := ventoQAScopedHijackWire(t)
	// An alternate child owner or a duplicate writer grant for the exact
	// same transport must not create concurrent write authority.
	originalOwner := g.owner
	otherDNS, e := boxDNS.VentoQANewDNSRouterFixture(originalOwner)
	if e != nil {
		t.Fatal(e)
	}
	if rr, gg, e := ventoQANewScopedHijack(originalOwner, otherDNS, g.transport, w, meta.Destination); e == nil || rr != nil || gg != nil {
		t.Fatal("duplicate scope writer grant")
	}
	if rr, gg, e := ventoQANewScopedHijack(g.r.ctx, g.dns, g.transport, w, meta.Destination); e == nil || rr != nil || gg != nil {
		t.Fatal("different DNS router owner context")
	}
	// Same transport labels and request; no borrowed caller, writer, or destination.
	r.HijackDNSPacket(s2.Context(context.Background()), wire, w, meta)
	r.HijackDNSPacket(context.Background(), wire, w2, meta)
	r.HijackDNSPacket(context.Background(), wire, w, meta2)
	if p.accepts.Load() != 0 || p2.accepts.Load() != 0 {
		t.Fatal("denied route reached a peer")
	}
	r.HijackDNSPacket(context.Background(), wire, w, meta)
	r2.HijackDNSPacket(s2.Context(context.Background()), wire, w2, meta2)
	for _, x := range []struct {
		w    *ventoQAHijackWriter
		dest net.PacketConn
		p    *ventoQAHijackDNSPeer
		leaf *ventoQAHijackDNSLeaf
		m    *ventoQAHijackDNSManager
	}{{w, dest, p, leaf, m}, {w2, dest2, p2, leaf2, m2}} {
		_ = x.dest.SetReadDeadline(time.Now().Add(time.Second))
		b := make([]byte, 4096)
		n, from, e := x.dest.ReadFrom(b)
		if e != nil {
			t.Fatal(e)
		}
		msg := new(mDNS.Msg)
		if from.String() != x.w.socket.LocalAddr().String() || msg.Unpack(b[:n]) != nil || msg.Id != 500 || !msg.Response || len(msg.Answer) != 1 || msg.Answer[0].(*mDNS.TXT).Txt[0] != x.p.label {
			t.Fatal("wrong exact response")
		}
		ventoQAHijackWaitPeer(t, "closed DNS peer", func() bool { return x.p.closed.Load() == 1 })
		if x.p.accepts.Load() != 1 || x.p.queries.Load() != 1 || x.leaf.calls.Load() != 1 || x.m.defaults.Load() != 0 || x.w.count.Load() != 1 {
			t.Fatal("unexpected peer, pool or default")
		}
	}
	ventoQAHijackWaitFree(t, r)
	s.Retire()
	r.HijackDNSPacket(context.Background(), wire, w, meta)
	if !g.retire(context.Background()) || w.count.Load() != 1 || p.accepts.Load() != 1 {
		t.Fatal("retired scope restarted")
	}
	fmt.Println("VENTO_QA_SCOPED_HIJACK_EXACT_PASS UDP=2 TCP=2 default=0 mismatched=3 duplicate_grant=1 wrong_owner=1")
}
func TestVentoQAScopedHijackRetireBeforeWrite(t *testing.T) {
	for _, mode := range []string{"caller", "owner", "scope", "grant"} {
		t.Run(mode, func(t *testing.T) {
			r, g, s, cancelOwner, p, leaf, m, w, dest, meta := ventoQAScopedHijackFixture(t, "A", "held", nil)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			wire := ventoQAScopedHijackWire(t)
			r.HijackDNSPacket(ctx, wire, w, meta)
			select {
			case <-p.seen:
			case <-time.After(time.Second):
				t.Fatal("actual TCP query missing")
			}
			ventoQAHijackAssertHeld(t, r, "scoped-exchange")
			r.HijackDNSPacket(ctx, wire, w, meta)
			g.mu.Lock()
			pending := g.attempt.done
			g.mu.Unlock()
			switch mode {
			case "caller":
				cancel()
			case "owner":
				cancelOwner()
			case "scope":
				s.Retire()
			case "grant":
				join, stop := context.WithTimeout(context.Background(), time.Second)
				defer stop()
				if !g.retire(join) {
					t.Fatal("grant did not cancel actual transport")
				}
			}
			select {
			case <-pending:
			case <-time.After(time.Second):
				t.Fatal("independent retirement failed to join")
			}
			join, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			if !g.retire(join) {
				t.Fatal("exchange did not join")
			}
			ventoQAHijackWaitPeer(t, "closed TCP", func() bool { return p.closed.Load() == 1 })
			_ = dest.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			b := make([]byte, 256)
			if _, _, e := dest.ReadFrom(b); e == nil || w.count.Load() != 0 || p.queries.Load() != 1 || leaf.calls.Load() != 1 || m.defaults.Load() != 0 {
				t.Fatal("retired exchange wrote or retried")
			}
			ventoQAHijackWaitFree(t, r)
			fmt.Printf("VENTO_QA_SCOPED_HIJACK_RETIRED_PASS mode=%s writes=0 join=1\n", mode)
		})
	}
}
func TestVentoQAScopedHijackWriterJoin(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	r, g, s, _, p, leaf, m, w, dest, meta := ventoQAScopedHijackFixture(t, "A", "normal", release)
	r.HijackDNSPacket(context.Background(), ventoQAScopedHijackWire(t), w, meta)
	select {
	case <-w.entered:
	case <-time.After(time.Second):
		t.Fatal("writer not entered")
	}
	s.Retire()
	short, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	if g.retire(short) {
		t.Fatal("noncooperative writer falsely joined")
	}
	ventoQAHijackAssertHeld(t, r, "scoped-writer")
	r.HijackDNSPacket(context.Background(), ventoQAScopedHijackWire(t), w, meta)
	once.Do(func() { close(release) })
	join, stopJoin := context.WithTimeout(context.Background(), time.Second)
	defer stopJoin()
	if !g.retire(join) {
		t.Fatal("writer failed retirement")
	}
	ventoQAHijackWaitFree(t, r)
	// The writer had already been admitted prior to retirement. A generic
	// writer can finish that send after retirement: count it, don't hide it.
	_ = dest.SetReadDeadline(time.Now().Add(time.Second))
	raw := make([]byte, 4096)
	if _, _, e := dest.ReadFrom(raw); e != nil || w.count.Load() != 1 || p.queries.Load() != 1 || leaf.calls.Load() != 1 || m.defaults.Load() != 0 {
		t.Fatal("writer join accounting wrong", e)
	}
	fmt.Println("VENTO_QA_SCOPED_HIJACK_WRITER_JOIN_PASS pending=1 exact_join=1 admitted_write=1 new_write=0")
}
