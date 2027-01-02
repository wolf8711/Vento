package transport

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
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type ventoQADNSLeaf struct {
	adapter.Outbound
	endpoint         M.Socksaddr
	calls            atomic.Int32
	entered, release chan struct{}
	late             bool
}

func (*ventoQADNSLeaf) Tag() string            { return "same-leaf" }
func (*ventoQADNSLeaf) Type() string           { return "socks" }
func (*ventoQADNSLeaf) Network() []string      { return []string{N.NetworkTCP} }
func (*ventoQADNSLeaf) Dependencies() []string { return nil }
func (o *ventoQADNSLeaf) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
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
func (*ventoQADNSLeaf) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("UDP unexpected")
}

type ventoQADNSManager struct {
	adapter.OutboundManager
	mu             sync.Mutex
	leaf, fallback adapter.Outbound
	defaults       atomic.Int32
}

func (m *ventoQADNSManager) Outbound(tag string) (adapter.Outbound, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.leaf, tag == "same-leaf" && m.leaf != nil
}
func (m *ventoQADNSManager) Default() adapter.Outbound { m.defaults.Add(1); return m.fallback }
func (m *ventoQADNSManager) set(leaf adapter.Outbound) { m.mu.Lock(); m.leaf = leaf; m.mu.Unlock() }

type ventoQADNSPeer struct {
	listener                 net.Listener
	endpoint                 M.Socksaddr
	mode, label              string
	accepts, queries, closed atomic.Int32
	seen                     chan struct{}
	wg                       sync.WaitGroup
}

func newVentoQADNSPeer(t *testing.T, label, mode string) *ventoQADNSPeer {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &ventoQADNSPeer{listener: ln, endpoint: M.ParseSocksaddr(ln.Addr().String()), label: label, mode: mode, seen: make(chan struct{}, 8)}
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
func (p *ventoQADNSPeer) serve(conn net.Conn) {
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
	if q.Id != 500 || len(q.Question) != 1 || q.Question[0].Name != "same.fixture.invalid." || (p.mode == "router-a" && q.Question[0].Qtype != mDNS.TypeA || p.mode != "router-a" && q.Question[0].Qtype != mDNS.TypeTXT) {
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
	if p.mode == "router-a" {
		r.Answer = []mDNS.RR{&mDNS.A{Hdr: mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.25")}}
	}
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
		_, e := ReadMessage(conn)
		if e != nil {
			return
		}
		p.queries.Add(1)
	}
}
func ventoQAWait(t *testing.T, what string, fn func() bool) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for !fn() {
		if time.Now().After(until) {
			t.Fatalf("timeout waiting %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}
func ventoQADNSQuery() *mDNS.Msg {
	q := new(mDNS.Msg)
	q.SetQuestion("same.fixture.invalid.", mDNS.TypeTXT)
	q.Id = 500
	return q
}
func ventoQADNSSetup(t *testing.T, p *ventoQADNSPeer) (*TCPTransport, *adapter.VentoTestScope, *ventoQADNSLeaf, *ventoQADNSManager) {
	t.Helper()
	leaf := &ventoQADNSLeaf{endpoint: p.endpoint}
	manager := &ventoQADNSManager{leaf: leaf, fallback: leaf}
	scope := adapter.NewVentoTestScope([]adapter.VentoTestMember{{Tag: leaf.Tag(), Type: leaf.Type()}})
	transport := NewTCPRaw(boxDNS.NewTransportAdapter(C.DNSTypeTCP, "same-resolver", nil), dialer.NewDetour(manager, leaf.Tag(), false), p.endpoint)
	t.Cleanup(scope.Retire)
	t.Cleanup(func() { _ = transport.multiplexer.Close() })
	if err := transport.VentoQABindScope(scope, leaf); err != nil {
		t.Fatal(err)
	}
	return transport, scope, leaf, manager
}
func ventoQADNSRequire(t *testing.T, response *mDNS.Msg, err error, label string) {
	t.Helper()
	if err != nil || response == nil || len(response.Answer) != 1 {
		t.Fatalf("response %v %v", response, err)
	}
	txt, ok := response.Answer[0].(*mDNS.TXT)
	if !ok || len(txt.Txt) != 1 || txt.Txt[0] != label {
		t.Fatalf("wrong resolver witness %v", response.Answer)
	}
}
func ventoQADNSDeny(t *testing.T, r *mDNS.Msg, err error) {
	t.Helper()
	if r != nil || !errors.Is(err, adapter.ErrVentoTestSelectionDenied) {
		t.Fatalf("expected scope denial, got %v %v", r, err)
	}
}

type ventoQADNSResult struct {
	r   *mDNS.Msg
	err error
}

func ventoQADNSAsync(t *TCPTransport, ctx context.Context, q *mDNS.Msg) <-chan ventoQADNSResult {
	ch := make(chan ventoQADNSResult, 2)
	t.ExchangeAsync(ctx, q, func(r *mDNS.Msg, e error) { ch <- ventoQADNSResult{r, e} })
	return ch
}
func ventoQADNSJoin(t *testing.T, ch <-chan ventoQADNSResult) ventoQADNSResult {
	t.Helper()
	select {
	case r := <-ch:
		select {
		case <-ch:
			t.Fatal("duplicate callback")
		default:
		}
		return r
	case <-time.After(3 * time.Second):
		t.Fatal("DNS worker did not join")
	}
	return ventoQADNSResult{}
}

func TestVentoQAScopedTCPDNSIsolation(t *testing.T) {
	a, b := newVentoQADNSPeer(t, "A", "normal"), newVentoQADNSPeer(t, "B", "normal")
	ta, sa, la, ma := ventoQADNSSetup(t, a)
	tb, sb, lb, mb := ventoQADNSSetup(t, b)
	q := ventoQADNSQuery()
	r, e := ta.Exchange(sa.Context(context.Background()), q)
	ventoQADNSRequire(t, r, e, "A")
	result := ventoQADNSJoin(t, ventoQADNSAsync(tb, sb.Context(context.Background()), q))
	ventoQADNSRequire(t, result.r, result.err, "B")
	// Reuse of the same scoped transport must open a new exact socket; not a
	// pooled connection and not a detached A/AAAA reuse probe.
	r, e = ta.Exchange(sa.Context(context.Background()), q)
	ventoQADNSRequire(t, r, e, "A")
	for _, x := range []struct {
		p *ventoQADNSPeer
		n int32
	}{{a, 2}, {b, 1}} {
		ventoQAWait(t, "closed after reply", func() bool { return x.p.closed.Load() == x.n })
	}
	time.Sleep(30 * time.Millisecond)
	if a.accepts.Load() != 2 || a.queries.Load() != 2 || b.accepts.Load() != 1 || b.queries.Load() != 1 || la.calls.Load() != 2 || lb.calls.Load() != 1 || ma.defaults.Load() != 0 || mb.defaults.Load() != 0 {
		t.Fatal("unexpected pool, query, fallback, or reuse probe")
	}
	fmt.Println("VENTO_QA_DNS_ISOLATION_PASS exact_queries=3 exact_closed=3 same_tags=2 extra_probe=0 default=0")
}
func TestVentoQAScopedTCPDNSDenied(t *testing.T) {
	a, b := newVentoQADNSPeer(t, "A", "normal"), newVentoQADNSPeer(t, "B", "normal")
	ta, sa, la, ma := ventoQADNSSetup(t, a)
	tb, sb, lb, mb := ventoQADNSSetup(t, b)
	q := ventoQADNSQuery()
	ctx := sa.Context(context.Background())
	deny := func(transport *TCPTransport, c context.Context) {
		r, e := transport.Exchange(c, q)
		ventoQADNSDeny(t, r, e)
	}
	deny(ta, context.Background())
	deny(tb, ctx)
	deny(ta, sb.Context(context.Background()))
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	deny(ta, cancelled)
	result := ventoQADNSJoin(t, ventoQADNSAsync(ta, sb.Context(context.Background()), q))
	ventoQADNSDeny(t, result.r, result.err)
	oldEndpoint := ta.serverAddr
	ta.serverAddr = b.endpoint
	deny(ta, ctx)
	ta.serverAddr = oldEndpoint
	oldDialer := ta.dialer
	ta.dialer = tb.dialer
	deny(ta, ctx)
	ta.dialer = oldDialer
	ma.set(lb)
	deny(ta, ctx)
	ma.set(la)
	unbound := NewTCPRaw(boxDNS.NewTransportAdapter(C.DNSTypeTCP, "same-resolver", nil), dialer.NewDetour(ma, la.Tag(), false), a.endpoint)
	defer unbound.multiplexer.Close()
	deny(unbound, ctx)
	if e := unbound.VentoQABindScope(sa, la); !errors.Is(e, adapter.ErrVentoTestSelectionDenied) {
		t.Fatal("used transport rebound")
	}
	virgin := NewTCPRaw(boxDNS.NewTransportAdapter(C.DNSTypeTCP, "same-resolver", nil), dialer.NewDetour(ma, la.Tag(), false), a.endpoint)
	defer virgin.multiplexer.Close()
	if e := virgin.VentoQABindScope(sa, la); !errors.Is(e, adapter.ErrVentoTestSelectionDenied) {
		t.Fatal("duplicate scope grant")
	}
	fresh := adapter.NewVentoTestScope([]adapter.VentoTestMember{{Tag: la.Tag(), Type: la.Type()}})
	defer fresh.Retire()
	if e := ta.VentoQABindScope(fresh, la); !errors.Is(e, adapter.ErrVentoTestSelectionDenied) {
		t.Fatal("bound transport rebound")
	}
	defaultTransport := NewTCPRaw(boxDNS.NewTransportAdapter(C.DNSTypeTCP, "same-resolver", nil), dialer.NewDefaultOutboundDetour(ma), a.endpoint)
	defer defaultTransport.multiplexer.Close()
	if e := defaultTransport.VentoQABindScope(fresh, la); !errors.Is(e, adapter.ErrVentoTestSelectionDenied) {
		t.Fatal("default detour bound")
	}
	deny(defaultTransport, fresh.Context(context.Background()))
	sa.Retire()
	deny(ta, ctx)
	if a.accepts.Load() != 0 || b.accepts.Load() != 0 || la.calls.Load() != 0 || lb.calls.Load() != 0 || ma.defaults.Load() != 0 || mb.defaults.Load() != 0 {
		t.Fatal("denied exchange reached peer/default")
	}
	fmt.Println("VENTO_QA_DNS_DENIED_PASS no_socket=1 wrong_scope=2 bare=1 wrong_endpoint=1 wrong_detour=1 manager_substitute=1 retired=1 default=0 rebind=0")
}
func TestVentoQAScopedTCPDNSLateDial(t *testing.T) {
	for _, mode := range []string{"parent", "scope"} {
		t.Run(mode, func(t *testing.T) {
			p := newVentoQADNSPeer(t, "A", "normal")
			tr, s, leaf, m := ventoQADNSSetup(t, p)
			leaf.late = true
			leaf.entered = make(chan struct{})
			leaf.release = make(chan struct{})
			var once sync.Once
			release := func() { once.Do(func() { close(leaf.release) }) }
			defer release()
			ctx, cancel := context.WithCancel(s.Context(context.Background()))
			defer cancel()
			ch := ventoQADNSAsync(tr, ctx, ventoQADNSQuery())
			select {
			case <-leaf.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("dial did not enter")
			}
			// Slot was acquired before the async worker. No second goroutine/dial.
			r, e := tr.Exchange(s.Context(context.Background()), ventoQADNSQuery())
			ventoQADNSDeny(t, r, e)
			if mode == "parent" {
				cancel()
			} else {
				s.Retire()
			}
			release()
			result := ventoQADNSJoin(t, ch)
			ventoQADNSDeny(t, result.r, result.err)
			ventoQAWait(t, "late socket accepted and closed", func() bool { return p.accepts.Load() == 1 && p.closed.Load() == 1 })
			if p.queries.Load() != 0 || leaf.calls.Load() != 1 || m.defaults.Load() != 0 {
				t.Fatal("late dial sent DNS")
			}
			fmt.Println("VENTO_QA_DNS_LATE_PASS socket_closed=1 query=0 joined=1 default=0 second_dial=0")
		})
	}
}
func TestVentoQAScopedTCPDNSHeldResponse(t *testing.T) {
	for _, mode := range []string{"parent", "scope"} {
		t.Run(mode, func(t *testing.T) {
			p := newVentoQADNSPeer(t, "A", "held")
			tr, s, leaf, m := ventoQADNSSetup(t, p)
			ctx, cancel := context.WithCancel(s.Context(context.Background()))
			defer cancel()
			ch := ventoQADNSAsync(tr, ctx, ventoQADNSQuery())
			select {
			case <-p.seen:
			case <-time.After(2 * time.Second):
				t.Fatal("query did not arrive")
			}
			if mode == "parent" {
				cancel()
			} else {
				s.Retire()
			}
			result := ventoQADNSJoin(t, ch)
			ventoQADNSDeny(t, result.r, result.err)
			ventoQAWait(t, "held query connection closed", func() bool { return p.closed.Load() == 1 })
			if p.queries.Load() != 1 || p.accepts.Load() != 1 || leaf.calls.Load() != 1 || m.defaults.Load() != 0 {
				t.Fatal("unexpected held response retry")
			}
			fmt.Println("VENTO_QA_DNS_HELD_PASS exact_query=1 closed=1 no_reply=1 joined=1 default=0")
		})
	}
}
func TestVentoQAScopedTCPDNSWrongResponse(t *testing.T) {
	for _, mode := range []string{"wrong-id", "wrong-question", "wrong-type", "wrong-qr", "malformed"} {
		t.Run(mode, func(t *testing.T) {
			p := newVentoQADNSPeer(t, "A", mode)
			tr, s, leaf, m := ventoQADNSSetup(t, p)
			r, e := tr.Exchange(s.Context(context.Background()), ventoQADNSQuery())
			if r != nil || e == nil {
				t.Fatalf("wrong response accepted %v %v", r, e)
			}
			if mode != "malformed" && e.Error() != "vento QA: scoped DNS response mismatch" {
				t.Fatalf("wrong response did not reach semantic validation: %v", e)
			}
			ventoQAWait(t, "wrong response connection closed", func() bool { return p.closed.Load() == 1 })
			if p.queries.Load() != 1 || p.accepts.Load() != 1 || leaf.calls.Load() != 1 || m.defaults.Load() != 0 {
				t.Fatal("wrong-response fallback/retry")
			}
			fmt.Println("VENTO_QA_DNS_WRONG_RESPONSE_PASS rejected=1 exact_query=1 default=0")
		})
	}
}
