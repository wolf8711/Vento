package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	boxDNS "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type ventoQAUDPLeaf struct {
	adapter.Outbound
	endpoint           M.Socksaddr
	calls, tcp, closes atomic.Int32
	entered, release   chan struct{}
}

func (*ventoQAUDPLeaf) Tag() string            { return "same-leaf" }
func (*ventoQAUDPLeaf) Type() string           { return "socks" }
func (*ventoQAUDPLeaf) Network() []string      { return []string{N.NetworkTCP, N.NetworkUDP} }
func (*ventoQAUDPLeaf) Dependencies() []string { return nil }
func (l *ventoQAUDPLeaf) DialContext(ctx context.Context, network string, endpoint M.Socksaddr) (net.Conn, error) {
	l.calls.Add(1)
	if network == N.NetworkTCP {
		l.tcp.Add(1)
		return nil, errors.New("TCP fallback attempted")
	}
	if network != N.NetworkUDP || endpoint != l.endpoint {
		return nil, errors.New("wrong UDP destination")
	}
	if l.entered != nil {
		close(l.entered)
		<-l.release
		ctx = context.Background()
	}
	c, e := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp4", endpoint.String())
	if e != nil {
		return nil, e
	}
	return &ventoQAUDPClosedConn{Conn: c, closes: &l.closes}, nil
}
func (*ventoQAUDPLeaf) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unexpected packet listener")
}

type ventoQAUDPClosedConn struct {
	net.Conn
	once   sync.Once
	closes *atomic.Int32
}

func (c *ventoQAUDPClosedConn) Close() error {
	var e error
	c.once.Do(func() { e = c.Conn.Close(); c.closes.Add(1) })
	return e
}

type ventoQAUDPPeer struct {
	udp                 *net.UDPConn
	tcp                 net.Listener
	endpoint            M.Socksaddr
	queries, tcpAccepts atomic.Int32
	seen                chan struct{}
	wg                  sync.WaitGroup
}

func newVentoQAUDPPeer(t *testing.T, label, mode string) *ventoQAUDPPeer {
	t.Helper()
	// TCP and UDP have independent ephemeral port spaces. Reserve both before
	// starting either fixture; only a bind collision can retry a fresh pair.
	var u *net.UDPConn
	var tcp net.Listener
	var e error
	for attempt := 0; attempt < 32; attempt++ {
		u, e = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if e != nil {
			t.Fatal(e)
		}
		tcp, e = net.Listen("tcp4", u.LocalAddr().String())
		if e == nil {
			break
		}
		_ = u.Close()
		if !errors.Is(e, syscall.EADDRINUSE) {
			t.Fatal(e)
		}
	}
	if e != nil || tcp == nil {
		t.Fatalf("cannot reserve paired UDP/TCP fixture: %v", e)
	}
	p := &ventoQAUDPPeer{udp: u, tcp: tcp, endpoint: M.ParseSocksaddr(u.LocalAddr().String()), seen: make(chan struct{}, 8)}
	p.wg.Add(2)
	go func() {
		defer p.wg.Done()
		for {
			c, e := tcp.Accept()
			if e != nil {
				return
			}
			p.tcpAccepts.Add(1)
			c.Close()
		}
	}()
	go func() {
		defer p.wg.Done()
		buf := make([]byte, 65536)
		for {
			n, from, e := u.ReadFromUDP(buf)
			if e != nil {
				return
			}
			q := new(mDNS.Msg)
			if q.Unpack(buf[:n]) != nil || (mode != "ordinary" && q.Id != 500) || len(q.Question) != 1 || q.Question[0].Name != "same.fixture.invalid." || q.Question[0].Qtype != mDNS.TypeTXT {
				continue
			}
			p.queries.Add(1)
			p.seen <- struct{}{}
			if mode == "held" {
				continue
			}
			r := new(mDNS.Msg)
			r.SetReply(q)
			r.Answer = []mDNS.RR{&mDNS.TXT{Hdr: mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeTXT, Class: mDNS.ClassINET, Ttl: 1}, Txt: []string{label}}}
			switch mode {
			case "truncated":
				r.Truncated = true
			case "wrong-id":
				r.Id++
			case "wrong-type":
				r.Question[0].Qtype = mDNS.TypeA
			case "wrong-question":
				r.Question[0].Name = "wrong.fixture.invalid."
			case "wrong-qr":
				r.Response = false
			case "malformed":
				_, _ = u.WriteToUDP([]byte{1, 2, 3}, from)
				continue
			}
			raw, e := r.Pack()
			if e != nil {
				continue
			}
			_, _ = u.WriteToUDP(raw, from)
		}
	}()
	t.Cleanup(func() { u.Close(); tcp.Close(); p.wg.Wait() })
	return p
}
func ventoQAUDPSetup(t *testing.T, p *ventoQAUDPPeer) (*UDPTransport, *adapter.VentoTestScope, *ventoQAUDPLeaf, *ventoQADNSManager) {
	t.Helper()
	leaf := &ventoQAUDPLeaf{endpoint: p.endpoint}
	m := &ventoQADNSManager{leaf: leaf, fallback: leaf}
	s := adapter.NewVentoTestScope([]adapter.VentoTestMember{{Tag: leaf.Tag(), Type: leaf.Type()}})
	tr := NewUDPRaw(log.NewNOPFactory().NewLogger("qa"), boxDNS.NewTransportAdapter(C.DNSTypeUDP, "same-resolver", nil), dialer.NewDetour(m, leaf.Tag(), false), p.endpoint)
	t.Cleanup(s.Retire)
	t.Cleanup(func() { _ = tr.multiplexer.Close() })
	if e := tr.VentoQABindScope(s, leaf); e != nil {
		t.Fatal(e)
	}
	return tr, s, leaf, m
}
func ventoQAUDPCount(t *testing.T, p *ventoQAUDPPeer, l *ventoQAUDPLeaf, m *ventoQADNSManager, queries, calls int32) {
	t.Helper()
	ventoQAWait(t, "UDP socket closure", func() bool { return l.closes.Load() == calls })
	if p.queries.Load() != queries || l.calls.Load() != calls || l.tcp.Load() != 0 || p.tcpAccepts.Load() != 0 || m.defaults.Load() != 0 {
		t.Fatalf("UDP unexpected query/call/TCP/default: %d %d %d %d %d", p.queries.Load(), l.calls.Load(), l.tcp.Load(), p.tcpAccepts.Load(), m.defaults.Load())
	}
}

func TestVentoQAScopedUDPDNSIsolation(t *testing.T) {
	a, b := newVentoQAUDPPeer(t, "A", "normal"), newVentoQAUDPPeer(t, "B", "normal")
	ta, sa, la, ma := ventoQAUDPSetup(t, a)
	tb, sb, lb, mb := ventoQAUDPSetup(t, b)
	ra, rb := ventoQARouter(t, sa.Context(context.Background())), ventoQARouter(t, sb.Context(context.Background()))
	qa, qb := adapter.DNSQueryOptions{Transport: ta}, adapter.DNSQueryOptions{Transport: tb}
	r, e := ra.Exchange(context.Background(), ventoQADNSQuery(), qa)
	ventoQADNSRequire(t, r, e, "A")
	result := ventoQADNSJoin(t, ventoQARouterAsync(rb, context.Background(), ventoQADNSQuery(), qb))
	ventoQADNSRequire(t, result.r, result.err, "B")
	// EDNS sizing must not modify the ordinary transport multiplexer or schedule
	// any reuse probe. Actual UDP payload remains one per scoped socket.
	q := ventoQADNSQuery()
	q.SetEdns0(4096, false)
	r, e = ra.Exchange(context.Background(), q, qa)
	ventoQADNSRequire(t, r, e, "A")
	if ta.udpSize.Load() != 2048 || tb.udpSize.Load() != 2048 {
		t.Fatal("scoped DNS mutated UDP pool")
	}
	ventoQAUDPCount(t, a, la, ma, 2, 2)
	ventoQAUDPCount(t, b, lb, mb, 1, 1)
	fmt.Println("VENTO_QA_UDP_DNS_ISOLATION_PASS exact_queries=3 closed=3 TCP=0 default=0")
}
func TestVentoQAScopedUDPDNSDenied(t *testing.T) {
	a, b := newVentoQAUDPPeer(t, "A", "normal"), newVentoQAUDPPeer(t, "B", "normal")
	ta, sa, la, ma := ventoQAUDPSetup(t, a)
	tb, _, lb, mb := ventoQAUDPSetup(t, b)
	ctx := sa.Context(context.Background())
	r, e := ta.Exchange(context.Background(), ventoQADNSQuery())
	ventoQADNSDeny(t, r, e)
	r, e = tb.Exchange(ctx, ventoQADNSQuery())
	ventoQADNSDeny(t, r, e)
	ra := ventoQARouter(t, ctx)
	result := ventoQADNSJoin(t, ventoQARouterAsync(ra, context.Background(), ventoQADNSQuery(), adapter.DNSQueryOptions{Transport: tb}))
	ventoQADNSDeny(t, result.r, result.err)
	oldAddr := ta.serverAddr
	ta.serverAddr = b.endpoint
	r, e = ta.Exchange(ctx, ventoQADNSQuery())
	ventoQADNSDeny(t, r, e)
	ta.serverAddr = oldAddr
	ma.set(lb)
	r, e = ta.Exchange(ctx, ventoQADNSQuery())
	ventoQADNSDeny(t, r, e)
	ma.set(la)
	// Even a currently valid UDP grant does not authorize TCP fallback.
	open, lease, scoped, e := ta.ventoQABegin(ctx)
	if e != nil || !scoped {
		t.Fatal("UDP admission unavailable", e)
	}
	conn, e := ta.dialer.DialContext(open, N.NetworkTCP, ta.serverAddr)
	if conn != nil || !errors.Is(e, adapter.ErrVentoTestSelectionDenied) {
		t.Fatal("UDP grant authorized TCP")
	}
	_ = lease.Finish(e)
	tcpLeaf := &ventoQADNSLeaf{endpoint: a.endpoint}
	tcpManager := &ventoQADNSManager{leaf: tcpLeaf, fallback: tcpLeaf}
	tcpScope := adapter.NewVentoTestScope([]adapter.VentoTestMember{{Tag: tcpLeaf.Tag(), Type: tcpLeaf.Type()}})
	defer tcpScope.Retire()
	unsupported := NewUDPRaw(log.NewNOPFactory().NewLogger("qa"), boxDNS.NewTransportAdapter(C.DNSTypeUDP, "same-resolver", nil), dialer.NewDetour(tcpManager, tcpLeaf.Tag(), false), a.endpoint)
	defer unsupported.multiplexer.Close()
	if e = unsupported.VentoQABindScope(tcpScope, tcpLeaf); !errors.Is(e, adapter.ErrVentoTestSelectionDenied) {
		t.Fatal("TCP-only leaf authorized UDP")
	}
	r, e = unsupported.Exchange(tcpScope.Context(context.Background()), ventoQADNSQuery())
	ventoQADNSDeny(t, r, e)
	if tcpLeaf.calls.Load() != 0 || tcpManager.defaults.Load() != 0 {
		t.Fatal("TCP-only leaf opened")
	}
	sa.Retire()
	r, e = ta.Exchange(ctx, ventoQADNSQuery())
	ventoQADNSDeny(t, r, e)
	ventoQAUDPCount(t, a, la, ma, 0, 0)
	ventoQAUDPCount(t, b, lb, mb, 0, 0)
	fmt.Println("VENTO_QA_UDP_DNS_DENIED_PASS no_socket=1 TCP=0 default=0")
}
func TestVentoQAScopedUDPDNSWrongResponse(t *testing.T) {
	for _, mode := range []string{"truncated", "wrong-id", "wrong-type", "wrong-question", "wrong-qr", "malformed"} {
		t.Run(mode, func(t *testing.T) {
			p := newVentoQAUDPPeer(t, "A", mode)
			tr, s, leaf, m := ventoQAUDPSetup(t, p)
			r := ventoQARouter(t, s.Context(context.Background()))
			result := ventoQADNSJoin(t, ventoQARouterAsync(r, context.Background(), ventoQADNSQuery(), adapter.DNSQueryOptions{Transport: tr}))
			if result.r != nil || result.err == nil {
				t.Fatalf("wrong UDP response accepted %v %v", result.r, result.err)
			}
			if mode != "malformed" && result.err.Error() != "vento QA: scoped UDP DNS response mismatch" {
				t.Fatalf("wrong semantic response %v", result.err)
			}
			ventoQAUDPCount(t, p, leaf, m, 1, 1)
			fmt.Printf("VENTO_QA_UDP_DNS_WRONG_PASS mode=%s TCP=0 retry=0\n", mode)
		})
	}
}
func TestVentoQAScopedUDPDNSRetirement(t *testing.T) {
	for _, stage := range []string{"dial", "response"} {
		for _, mode := range []string{"caller", "owner", "scope"} {
			t.Run(stage+"-"+mode, func(t *testing.T) {
				peerMode := "held"
				p := newVentoQAUDPPeer(t, "A", peerMode)
				tr, s, leaf, m := ventoQAUDPSetup(t, p)
				owner, cancelOwner := context.WithCancel(s.Context(context.Background()))
				defer cancelOwner()
				caller, cancelCaller := context.WithCancel(context.Background())
				defer cancelCaller()
				router := ventoQARouter(t, owner)
				var once sync.Once
				release := func() {
					if stage == "dial" {
						once.Do(func() { close(leaf.release) })
					}
				}
				defer release()
				entered := (<-chan struct{})(p.seen)
				if stage == "dial" {
					leaf.entered = make(chan struct{})
					leaf.release = make(chan struct{})
					entered = leaf.entered
				}
				opts := adapter.DNSQueryOptions{Transport: tr}
				ch := ventoQARouterAsync(router, caller, ventoQADNSQuery(), opts)
				select {
				case <-entered:
				case <-time.After(2 * time.Second):
					t.Fatal("UDP did not enter")
				}
				busy, e := router.Exchange(context.Background(), ventoQADNSQuery(), opts)
				ventoQADNSDeny(t, busy, e)
				switch mode {
				case "caller":
					cancelCaller()
				case "owner":
					cancelOwner()
				case "scope":
					s.Retire()
				}
				release()
				result := ventoQADNSJoin(t, ch)
				ventoQADNSDeny(t, result.r, result.err)
				expected := int32(0)
				if stage == "response" {
					expected = 1
				}
				ventoQAUDPCount(t, p, leaf, m, expected, 1)
				fmt.Printf("VENTO_QA_UDP_DNS_RETIRED_PASS stage=%s mode=%s queries=%d closed=1 TCP=0\n", stage, mode, expected)
			})
		}
	}
}

func TestVentoQAOrdinaryUDPDNSBaseline(t *testing.T) {
	p := newVentoQAUDPPeer(t, "ordinary", "ordinary")
	leaf := &ventoQAUDPLeaf{endpoint: p.endpoint}
	m := &ventoQADNSManager{leaf: leaf, fallback: leaf}
	tr := NewUDPRaw(log.NewNOPFactory().NewLogger("qa"), boxDNS.NewTransportAdapter(C.DNSTypeUDP, "same-resolver", nil), dialer.NewDetour(m, leaf.Tag(), false), p.endpoint)
	defer tr.multiplexer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r, e := tr.Exchange(ctx, ventoQADNSQuery())
	ventoQADNSRequire(t, r, e, "ordinary")
	if e = tr.multiplexer.Close(); e != nil {
		t.Fatal(e)
	}
	ventoQAUDPCount(t, p, leaf, m, 1, 1)
	fmt.Println("VENTO_QA_UDP_DNS_ORDINARY_PASS query=1 TCP=0")
}
