package transport

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	boxDNS "github.com/sagernet/sing-box/dns"
)

func ventoQARouter(t *testing.T, owner context.Context) *boxDNS.Router {
	t.Helper()
	r, e := boxDNS.VentoQANewDNSRouterFixture(owner)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func ventoQARouterAsync(r *boxDNS.Router, ctx context.Context, q *mDNS.Msg, opts adapter.DNSQueryOptions) <-chan ventoQADNSResult {
	ch := make(chan ventoQADNSResult, 2)
	r.ExchangeAsync(ctx, q, opts, func(msg *mDNS.Msg, e error) { ch <- ventoQADNSResult{msg, e} })
	return ch
}

func TestVentoQAScopedDNSRouterIsolation(t *testing.T) {
	a, b := newVentoQADNSPeer(t, "A", "normal"), newVentoQADNSPeer(t, "B", "normal")
	ta, sa, la, ma := ventoQADNSSetup(t, a)
	tb, sb, lb, mb := ventoQADNSSetup(t, b)
	ra, rb := ventoQARouter(t, sa.Context(context.Background())), ventoQARouter(t, sb.Context(context.Background()))
	qa, qb := adapter.DNSQueryOptions{Transport: ta}, adapter.DNSQueryOptions{Transport: tb}
	r, e := ra.Exchange(context.Background(), ventoQADNSQuery(), qa)
	ventoQADNSRequire(t, r, e, "A")
	result := ventoQADNSJoin(t, ventoQARouterAsync(rb, context.Background(), ventoQADNSQuery(), qb))
	ventoQADNSRequire(t, result.r, result.err, "B")
	// Same name/tag and no cache-disable flags; must still issue distinct
	// physical requests. The shared Router client is deliberately nil.
	r, e = ra.Exchange(sa.Context(context.Background()), ventoQADNSQuery(), qa)
	ventoQADNSRequire(t, r, e, "A")
	ventoQAWait(t, "router peers closed", func() bool { return a.closed.Load() == 2 && b.closed.Load() == 1 })
	if a.accepts.Load() != 2 || a.queries.Load() != 2 || b.accepts.Load() != 1 || b.queries.Load() != 1 || la.calls.Load() != 2 || lb.calls.Load() != 1 || ma.defaults.Load() != 0 || mb.defaults.Load() != 0 {
		t.Fatal("router source/cache/fallback mismatch")
	}
	fmt.Println("VENTO_QA_DNS_ROUTER_ISOLATION_PASS exact_queries=3 same_tags=2 default=0")
}

func TestVentoQAScopedDNSRouterDenied(t *testing.T) {
	a, b := newVentoQADNSPeer(t, "A", "normal"), newVentoQADNSPeer(t, "B", "normal")
	ta, sa, la, ma := ventoQADNSSetup(t, a)
	tb, sb, lb, mb := ventoQADNSSetup(t, b)
	owner, cancelOwner := context.WithCancel(sa.Context(context.Background()))
	defer cancelOwner()
	ra := ventoQARouter(t, owner)
	ordinary := ventoQARouter(t, context.Background())
	qa := adapter.DNSQueryOptions{Transport: ta}
	qb := adapter.DNSQueryOptions{Transport: tb}
	ctx := context.Background()
	deny := func(r *boxDNS.Router, c context.Context, q *mDNS.Msg, o adapter.DNSQueryOptions) {
		resp, e := r.Exchange(c, q, o)
		ventoQADNSDeny(t, resp, e)
		result := ventoQADNSJoin(t, ventoQARouterAsync(r, c, q, o))
		ventoQADNSDeny(t, result.r, result.err)
	}
	deny(ra, ctx, ventoQADNSQuery(), qb)
	deny(ra, sb.Context(ctx), ventoQADNSQuery(), qa)
	deny(ra, ctx, ventoQADNSQuery(), adapter.DNSQueryOptions{})
	deny(ordinary, sa.Context(ctx), ventoQADNSQuery(), qa)
	deny(ordinary, ctx, ventoQADNSQuery(), qa)
	deny(ra, ctx, nil, qa)
	ttl := uint32(12)
	for _, o := range []adapter.DNSQueryOptions{
		{Transport: ta, RewriteTTL: &ttl}, {Transport: ta, Timeout: time.Second},
		{Transport: ta, Strategy: C.DomainStrategyIPv4Only}, {Transport: ta, LookupStrategy: C.DomainStrategyIPv6Only},
		{Transport: ta, ClientSubnet: netip.MustParsePrefix("192.0.2.0/24")}, {Transport: ta, RemoveClientSubnet: true},
	} {
		deny(ra, ctx, ventoQADNSQuery(), o)
	}
	discovery := ventoQADNSQuery()
	discovery.Question[0] = mDNS.Question{Name: "_dns.resolver.invalid.", Qtype: mDNS.TypeSVCB, Qclass: mDNS.ClassINET}
	deny(ra, ctx, discovery, qa)
	for _, r := range []*boxDNS.Router{ra, ordinary} {
		addrs, e := r.Lookup(ctx, "same.fixture.invalid", qa)
		if e != adapter.ErrVentoTestSelectionDenied || addrs != nil {
			t.Fatalf("lookup not denied %v %v", addrs, e)
		}
	}
	addrs, e := ra.Lookup(ctx, "same.fixture.invalid", adapter.DNSQueryOptions{})
	if e != adapter.ErrVentoTestSelectionDenied || addrs != nil {
		t.Fatal("implicit lookup not denied")
	}
	cancelOwner()
	deny(ra, ctx, ventoQADNSQuery(), qa)
	sa.Retire()
	deny(ra, ctx, ventoQADNSQuery(), qa)
	if a.accepts.Load() != 0 || b.accepts.Load() != 0 || la.calls.Load() != 0 || lb.calls.Load() != 0 || ma.defaults.Load() != 0 || mb.defaults.Load() != 0 {
		t.Fatal("denied router reached peer")
	}
	// Ordinary prepareExchange still processes an ordinary malformed message.
	// A nil client would panic if the test accidentally entered normal exchange.
	ordinaryResponse, err := ordinary.Exchange(ctx, &mDNS.Msg{MsgHdr: mDNS.MsgHdr{Id: 27}}, adapter.DNSQueryOptions{})
	if err != nil || ordinaryResponse == nil || ordinaryResponse.Id != 27 || ordinaryResponse.Rcode != mDNS.RcodeFormatError {
		t.Fatalf("ordinary malformed baseline %v %v", ordinaryResponse, err)
	}
	fmt.Println("VENTO_QA_DNS_ROUTER_DENIED_PASS no_socket=1 ordinary_baseline=1")
}
func TestVentoQAScopedDNSRouterReverseMapping(t *testing.T) {
	p := newVentoQADNSPeer(t, "A", "router-a")
	tr, s, leaf, m := ventoQADNSSetup(t, p)
	r := ventoQARouter(t, s.Context(context.Background()))
	q := ventoQADNSQuery()
	q.Question[0].Qtype = mDNS.TypeA
	o := adapter.DNSQueryOptions{Transport: tr}
	addr := netip.MustParseAddr("192.0.2.25")
	verify := func(msg *mDNS.Msg, e error) {
		if e != nil || msg == nil || len(msg.Answer) != 1 {
			t.Fatalf("A response %v %v", msg, e)
		}
		a, ok := msg.Answer[0].(*mDNS.A)
		if !ok || a.A.String() != addr.String() {
			t.Fatalf("wrong A answer %v", msg.Answer)
		}
		if name, ok := r.LookupReverseMapping(addr); ok || name != "" {
			t.Fatal("scoped response polluted reverse mapping")
		}
	}
	msg, e := r.Exchange(context.Background(), q, o)
	verify(msg, e)
	result := ventoQADNSJoin(t, ventoQARouterAsync(r, context.Background(), q, o))
	verify(result.r, result.err)
	ventoQAWait(t, "A peers closed", func() bool { return p.closed.Load() == 2 })
	if p.queries.Load() != 2 || p.accepts.Load() != 2 || leaf.calls.Load() != 2 || m.defaults.Load() != 0 {
		t.Fatal("A exchange reused or rerouted")
	}
	fmt.Println("VENTO_QA_DNS_ROUTER_REVERSE_PASS exact_queries=2 reverse_mapping=0")
}

func TestVentoQAScopedDNSRouterRetirement(t *testing.T) {
	for _, stage := range []string{"dial", "response"} {
		for _, mode := range []string{"caller", "owner", "scope"} {
			t.Run(stage+"-"+mode, func(t *testing.T) {
				peerMode := "normal"
				if stage == "response" {
					peerMode = "held"
				}
				p := newVentoQADNSPeer(t, "A", peerMode)
				tr, s, leaf, m := ventoQADNSSetup(t, p)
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
					leaf.late = true
					leaf.entered = make(chan struct{})
					leaf.release = make(chan struct{})
					entered = leaf.entered
				}
				opts := adapter.DNSQueryOptions{Transport: tr}
				ch := ventoQARouterAsync(router, caller, ventoQADNSQuery(), opts)
				select {
				case <-entered:
				case <-time.After(2 * time.Second):
					t.Fatal("router query did not start")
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
				ventoQAWait(t, "router retired socket closed", func() bool { return p.accepts.Load() == 1 && p.closed.Load() == 1 })
				wantQueries := int32(0)
				if stage == "response" {
					wantQueries = 1
				}
				if p.queries.Load() != wantQueries || leaf.calls.Load() != 1 || m.defaults.Load() != 0 {
					t.Fatalf("retired router sent or retried DNS %d", p.queries.Load())
				}
				fmt.Printf("VENTO_QA_DNS_ROUTER_RETIRED_PASS stage=%s mode=%s queries=%d closed=1 joined=1 default=0\n", stage, mode, wantQueries)
			})
		}
	}
}
