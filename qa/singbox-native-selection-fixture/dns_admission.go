package adapter

// Disposable QA only. The DNS grant is tied to one source scope, one virgin
// TCP transport, one explicit detour object and one literal loopback endpoint.
// This does not authorize the DNS router/hijack, real protocol carrier or AAR.
import (
	"context"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"net"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type ventoQADNSGrant struct {
	scope       *VentoTestScope
	transport   any
	detour      N.Dialer
	leaf        Outbound
	endpoint    M.Socksaddr
	network     string
	busy        bool // scope.mu
	hijackToken any  // one immutable route writer grant for this source
}

type VentoQADNSBinding struct {
	mu    sync.Mutex
	used  bool
	grant *ventoQADNSGrant
}
type VentoQADNSLease struct {
	grant  *ventoQADNSGrant
	ctx    context.Context
	cancel func()
	dialed atomic.Bool
	done   atomic.Bool
}
type ventoQADNSLeaseKey struct{}

func ventoQAExactPointer(v any) bool {
	if v == nil {
		return false
	}
	r := reflect.ValueOf(v)
	return r.Kind() == reflect.Ptr && !r.IsNil()
}
func VentoQAExactDNSLeaf(a, b Outbound) bool {
	return ventoQAExactPointer(a) && ventoQAExactPointer(b) && a == b
}
func (b *VentoQADNSBinding) Bind(scope *VentoTestScope, transport any, detour N.Dialer, leaf Outbound, endpoint M.Socksaddr, network string) error {
	if scope == nil || !ventoQAExactPointer(transport) || !ventoQAExactPointer(detour) || !ventoQAExactPointer(leaf) || !endpoint.Addr.IsLoopback() || endpoint.Port == 0 || endpoint.Fqdn != "" || leaf.Type() == "direct" || (network != N.NetworkTCP && network != N.NetworkUDP) || !slices.Contains(leaf.Network(), network) {
		return ErrVentoTestSelectionDenied
	}
	if _, group := leaf.(OutboundGroup); group {
		return ErrVentoTestSelectionDenied
	}
	if _, _, err := VentoQABindRoute(scope.Context(context.Background()), []Outbound{leaf}); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	scope.mu.Lock()
	defer scope.mu.Unlock()
	if b.used || b.grant != nil || scope.retired.Load() || scope.dnsGrant != nil {
		return ErrVentoTestSelectionDenied
	}
	g := &ventoQADNSGrant{scope: scope, transport: transport, detour: detour, leaf: leaf, endpoint: endpoint, network: network}
	b.grant = g
	scope.dnsGrant = g
	return nil
}

// Begin occurs synchronously before any scoped asynchronous worker is queued.
// A bound transport must never enter the ordinary pool even with bare context.
func (b *VentoQADNSBinding) Begin(ctx context.Context, transport any, detour N.Dialer, endpoint M.Socksaddr, network string) (context.Context, *VentoQADNSLease, bool, error) {
	b.mu.Lock()
	b.used = true
	g := b.grant
	b.mu.Unlock()
	bound, scoped := ctx.Value(ventoTestScopeKey{}).(ventoTestSelection)
	if g == nil && !scoped {
		return ctx, nil, false, nil
	}
	if !scoped || g == nil || bound.scope != g.scope || len(bound.path) != 0 || ctx.Err() != nil || ventoQADNSOwnerCancelled(ctx) || g.transport != transport || g.detour != detour || g.endpoint != endpoint || g.network != network {
		return ctx, nil, true, ErrVentoTestSelectionDenied
	}
	s := g.scope
	s.mu.Lock()
	if s.retired.Load() || s.dnsGrant != g || g.busy {
		s.mu.Unlock()
		return ctx, nil, true, ErrVentoTestSelectionDenied
	}
	g.busy = true
	s.mu.Unlock()
	open, release, err := s.openContext(ctx)
	if err != nil {
		s.mu.Lock()
		g.busy = false
		s.mu.Unlock()
		return ctx, nil, true, err
	}
	deadline, cancel := context.WithTimeout(open, 5*time.Second)
	routed, _, err := VentoQABindRoute(deadline, []Outbound{g.leaf})
	if err != nil {
		cancel()
		release()
		s.mu.Lock()
		g.busy = false
		s.mu.Unlock()
		return ctx, nil, true, err
	}
	l := &VentoQADNSLease{grant: g, ctx: routed, cancel: func() { cancel(); release() }}
	return context.WithValue(routed, ventoQADNSLeaseKey{}, l), l, true, nil
}
func (l *VentoQADNSLease) Valid() bool {
	return l != nil && !l.done.Load() && l.ctx.Err() == nil && !ventoQADNSOwnerCancelled(l.ctx) && !l.grant.scope.retired.Load()
}

// Completion is the response acceptance fence. No callback is invoked while
// holding the scope mutex. The caller must join the callback before claiming
// complete retirement of a noncooperative dial worker.
func (l *VentoQADNSLease) Finish(err error) error {
	if l == nil || !l.done.CompareAndSwap(false, true) {
		return ErrVentoTestSelectionDenied
	}
	s := l.grant.scope
	s.mu.Lock()
	if s.retired.Load() || l.ctx.Err() != nil || ventoQADNSOwnerCancelled(l.ctx) || s.dnsGrant != l.grant || !l.grant.busy {
		err = ErrVentoTestSelectionDenied
	}
	l.grant.busy = false
	s.mu.Unlock()
	l.cancel()
	return err
}

// Validate the real detour's explicit current and cached outbound instance.
// No group, default, direct, endpoint substitution, or second dial attempt.
func VentoQADNSDetourCheck(ctx context.Context, detour N.Dialer, tag string, leaf Outbound, network string, endpoint M.Socksaddr) error {
	l, _ := ctx.Value(ventoQADNSLeaseKey{}).(*VentoQADNSLease)
	if !l.Valid() || !ventoQAExactPointer(detour) || !ventoQAExactPointer(leaf) || l.grant.detour != detour || l.grant.leaf != leaf || tag == "" || tag != leaf.Tag() || network != l.grant.network || endpoint != l.grant.endpoint {
		return ErrVentoTestSelectionDenied
	}
	return nil
}
func VentoQADNSDetourDial(ctx context.Context, detour N.Dialer, tag string, leaf Outbound, network string, endpoint M.Socksaddr) (net.Conn, error) {
	if err := VentoQADNSDetourCheck(ctx, detour, tag, leaf, network, endpoint); err != nil {
		return nil, err
	}
	l := ctx.Value(ventoQADNSLeaseKey{}).(*VentoQADNSLease)
	if !l.dialed.CompareAndSwap(false, true) {
		return nil, ErrVentoTestSelectionDenied
	}
	return VentoQADial(ctx, leaf, network, endpoint)
}

// Router uses this only as an exact source/grant identity check. It cannot
// acquire the transport lease or authorize alternate/default DNS.
func VentoQADNSRouterValidate(ctx context.Context, transport DNSTransport) error {
	if ctx == nil || ctx.Err() != nil || ventoQADNSOwnerCancelled(ctx) || !ventoQAExactPointer(transport) {
		return ErrVentoTestSelectionDenied
	}
	bound, ok := ctx.Value(ventoTestScopeKey{}).(ventoTestSelection)
	if !ok || bound.scope == nil || len(bound.path) != 0 {
		return ErrVentoTestSelectionDenied
	}
	s := bound.scope
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired.Load() || ctx.Err() != nil || ventoQADNSOwnerCancelled(ctx) || s.dnsGrant == nil || s.dnsGrant.transport != transport {
		return ErrVentoTestSelectionDenied
	}
	return nil
}

// This is deny-only on the ordinary router path. The exact grant (not this
// method or a reported tag) is the scoped authority.
func (b *VentoQADNSBinding) Bound() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.grant != nil
}

// Retain the actual owner context as a synchronous cancellation witness;
// AfterFunc wakes blocked I/O, but a delayed cancellation callback must not
// authorize a late dial or response.
type ventoQADNSOwnerKey struct{}

func VentoQADNSWithOwner(ctx, owner context.Context) context.Context {
	return context.WithValue(ctx, ventoQADNSOwnerKey{}, owner)
}
func ventoQADNSOwnerCancelled(ctx context.Context) bool {
	owner, ok := ctx.Value(ventoQADNSOwnerKey{}).(context.Context)
	return ok && owner.Err() != nil
}

// Only one immutable route/writer grant may ever be claimed for a scoped DNS
// transport. A second Router, even with the same scope and tag, cannot borrow
// the grant or bypass its still-pending packet writer.
func VentoQADNSHijackGrant(ctx context.Context, transport DNSTransport, token any, claim bool) bool {
	if !ventoQAExactPointer(token) || VentoQADNSRouterValidate(ctx, transport) != nil {
		return false
	}
	bound := ctx.Value(ventoTestScopeKey{}).(ventoTestSelection)
	s := bound.scope
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.dnsGrant
	if s.retired.Load() || ctx.Err() != nil || ventoQADNSOwnerCancelled(ctx) || g == nil || g.transport != transport {
		return false
	}
	if claim {
		if g.hijackToken != nil {
			return false
		}
		g.hijackToken = token
		return true
	}
	return g.hijackToken == token
}
