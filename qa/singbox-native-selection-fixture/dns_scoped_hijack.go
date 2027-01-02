package route

// Disposable QA-only route entry. A bound DNS transport alone is not writer
// authority. This does not certify the production sing-tun packet writer.
import (
	"context"
	"reflect"
	"sync"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sync/semaphore"
)

type ventoQAHijackKey struct{}
type ventoQAHijackGrant struct {
	r           *Router
	owner       context.Context
	dns         *dns.Router
	transport   adapter.DNSTransport
	writer      N.PacketWriter
	destination M.Socksaddr
	mu          sync.Mutex
	retired     bool
	attempt     *ventoQAHijackAttempt
}
type ventoQAHijackAttempt struct {
	ctx       context.Context
	cancel    context.CancelFunc
	stopOwner func() bool
	done      chan struct{}
}

func ventoQAHijackPointer(v any) bool {
	if v == nil {
		return false
	}
	r := reflect.ValueOf(v)
	return r.Kind() == reflect.Ptr && !r.IsNil()
}

// Only the fixture constructs a scoped route with a virgin, exact writer and
// literal response destination. Scope ownership of the DNS router is checked
// again by its actual Exchange implementation; no ordinary fallback.
func ventoQANewScopedHijack(owner context.Context, dr *dns.Router, tr adapter.DNSTransport, writer N.PacketWriter, destination M.Socksaddr) (*Router, *ventoQAHijackGrant, error) {
	if owner == nil || !adapter.VentoQAHasScope(owner) || dr == nil || !dr.VentoQAHijackOwner(owner) || !ventoQAHijackPointer(tr) || !ventoQAHijackPointer(writer) || !destination.Addr.IsLoopback() || destination.Port == 0 || destination.Fqdn != "" {
		return nil, nil, adapter.ErrVentoTestSelectionDenied
	}
	bound, e := adapter.VentoQABindIngress(owner, context.Background())
	if e != nil || adapter.VentoQADNSRouterValidate(adapter.VentoQADNSWithOwner(bound, owner), tr) != nil {
		return nil, nil, adapter.ErrVentoTestSelectionDenied
	}
	g := &ventoQAHijackGrant{owner: owner, dns: dr, transport: tr, writer: writer, destination: destination}
	if !adapter.VentoQADNSHijackGrant(adapter.VentoQADNSWithOwner(bound, owner), tr, g, true) {
		return nil, nil, adapter.ErrVentoTestSelectionDenied
	}
	r := &Router{ctx: context.WithValue(owner, ventoQAHijackKey{}, g), logger: log.NewNOPFactory().NewLogger("qa"), dns: dr, dnsHijackSem: semaphore.NewWeighted(1)}
	g.r = r
	return r, g, nil
}
func (g *ventoQAHijackGrant) valid(ctx context.Context) bool {
	return ctx != nil && ctx.Err() == nil && g.r.ctx.Err() == nil && adapter.VentoQADNSHijackGrant(ctx, g.transport, g, false)
}
func (r *Router) ventoQAScopedHijack(ctx context.Context, payload []byte, writer N.PacketWriter, metadata adapter.InboundContext) {
	if r.ctx == nil {
		return
	}
	g, _ := r.ctx.Value(ventoQAHijackKey{}).(*ventoQAHijackGrant)
	if g == nil || g.r != r || r.dns != g.dns || !ventoQAHijackPointer(writer) || writer != g.writer || metadata.Destination != g.destination || ctx == nil || ctx.Err() != nil {
		return
	}
	var q mDNS.Msg
	if q.Unpack(payload) != nil {
		return
	}
	bound, e := adapter.VentoQABindIngress(r.ctx, ctx)
	if e != nil {
		return
	}
	bound = adapter.VentoQADNSWithOwner(bound, r.ctx)
	g.mu.Lock()
	if g.retired || g.attempt != nil || !g.valid(bound) || !r.dnsHijackSem.TryAcquire(1) {
		g.mu.Unlock()
		return
	}
	call, cancel := context.WithCancel(bound)
	a := &ventoQAHijackAttempt{ctx: call, cancel: cancel, stopOwner: context.AfterFunc(r.ctx, cancel), done: make(chan struct{})}
	g.attempt = a
	g.mu.Unlock()
	go func() {
		// Join includes the actual synchronous Router.Exchange and final
		// packet writer, not merely async dispatch or transport return.
		defer func() {
			a.stopOwner()
			a.cancel()
			g.mu.Lock()
			r.dnsHijackSem.Release(1)
			g.attempt = nil
			close(a.done)
			g.mu.Unlock()
		}()
		response, e := g.dns.Exchange(a.ctx, &q, adapter.DNSQueryOptions{Transport: g.transport})
		if e != nil || response == nil {
			return
		}
		g.mu.Lock()
		// This is the write-admission fence. A generic PacketWriter may
		// block after it has been admitted; retirement does not claim that
		// such an already-started write has stopped until done is observed.
		admit := !g.retired && g.attempt == a && g.valid(a.ctx)
		g.mu.Unlock()
		if admit && a.ctx.Err() == nil && g.valid(a.ctx) {
			_ = r.writeDNSPacketResponse(&q, response, g.writer, g.destination)
		}
	}()
}
func (g *ventoQAHijackGrant) retire(ctx context.Context) bool {
	g.mu.Lock()
	g.retired = true
	a := g.attempt
	if a != nil {
		a.cancel()
	}
	g.mu.Unlock()
	if a == nil {
		return true
	}
	select {
	case <-a.done:
		return true
	case <-ctx.Done():
		return false
	}
}
