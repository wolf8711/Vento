package adapter

// Vento QA experiment only. This file is copied into a disposable pinned
// upstream checkout by CI. It is not part of the production native library.
// This fixture guards group resolution and actual group leaf opens, cancels
// pending opens and closes registered fixture sockets. It does NOT certify
// production protocol optional interfaces, router/static/DNS/detour admission,
// underlying handshake traffic or cancellation behavior of real protocols.
import (
	"context"
	"errors"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

var ErrVentoTestSelectionDenied = errors.New("vento QA: scoped member selection denied")

type VentoTestMember struct {
	Tag         string
	Type        string
	AllowDirect bool
}

type VentoTestScope struct {
	paths   [][]VentoTestMember
	retired atomic.Bool
	mu      sync.Mutex
	stop    context.Context
	cancel  context.CancelFunc
	active  map[*ventoQAOpened]struct{}
}

type ventoTestScopeKey struct{}
type ventoTestSelection struct {
	scope *VentoTestScope
	path  []VentoTestMember
}

func NewVentoTestScope(paths ...[]VentoTestMember) *VentoTestScope {
	stop, cancel := context.WithCancel(context.Background())
	s := &VentoTestScope{stop: stop, cancel: cancel, active: make(map[*ventoQAOpened]struct{})}
	for _, p := range paths {
		s.paths = append(s.paths, append([]VentoTestMember(nil), p...))
	}
	return s
}

func (s *VentoTestScope) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, ventoTestScopeKey{}, ventoTestSelection{scope: s})
}

func (s *VentoTestScope) Retire() {
	s.mu.Lock()
	s.retired.Store(true)
	s.cancel()
	active := make([]*ventoQAOpened, 0, len(s.active))
	for c := range s.active {
		active = append(active, c)
	}
	s.mu.Unlock()
	for _, c := range active {
		_ = c.close()
	}
}

func ResolveChainLeaf(ctx context.Context, picked Outbound) (context.Context, Outbound, error) {
	resolvedCtx, leaf, err := resolveChainLeafOriginalVentoQA(ctx, picked)
	if err != nil {
		return resolvedCtx, leaf, err
	}
	bound, ok := ctx.Value(ventoTestScopeKey{}).(ventoTestSelection)
	if !ok {
		return resolvedCtx, leaf, nil
	} // upstream behavior unchanged
	if bound.scope.retired.Load() || leaf == nil {
		return ctx, nil, ErrVentoTestSelectionDenied
	}
	path := append(append([]VentoTestMember(nil), bound.path...), VentoTestMember{Tag: leaf.Tag(), Type: leaf.Type()})
	_, isGroup := leaf.(OutboundGroup)
	for _, allowed := range bound.scope.paths {
		if len(allowed) < len(path) || (isGroup && len(allowed) == len(path)) || (!isGroup && len(allowed) != len(path)) {
			continue
		}
		matches := true
		for i, member := range path {
			if member.Tag != allowed[i].Tag || member.Type != allowed[i].Type || (member.Type == "direct" && !allowed[i].AllowDirect) {
				matches = false
				break
			}
		}
		if matches && !bound.scope.retired.Load() {
			return context.WithValue(resolvedCtx, ventoTestScopeKey{}, ventoTestSelection{scope: bound.scope, path: path}), leaf, nil
		}
	}
	return ctx, nil, ErrVentoTestSelectionDenied
}

// QA fixture wrappers deliberately expose only net.Conn / net.PacketConn.
// They must not be used in a production build: native extended bufio interfaces
// and real protocol early handshakes need separate compatible lifecycle hooks.
type ventoQAOpened struct {
	scope  *VentoTestScope
	conn   io.Closer
	cancel func()
	once   sync.Once
	err    error
}

func (c *ventoQAOpened) close() error {
	c.once.Do(func() {
		c.cancel()
		c.err = c.conn.Close()
		c.scope.mu.Lock()
		delete(c.scope.active, c)
		c.scope.mu.Unlock()
	})
	return c.err
}

type ventoQATCP struct {
	net.Conn
	owner *ventoQAOpened
}

func (c *ventoQATCP) Close() error { return c.owner.close() }

type ventoQAUDP struct {
	net.PacketConn
	owner *ventoQAOpened
}

func (c *ventoQAUDP) Close() error { return c.owner.close() }

func ventoQAOpenScope(ctx context.Context, leaf Outbound) (*VentoTestScope, bool, error) {
	bound, ok := ctx.Value(ventoTestScopeKey{}).(ventoTestSelection)
	if !ok {
		return nil, false, nil
	}
	if bound.scope.retired.Load() || ctx.Err() != nil || leaf == nil || len(bound.path) == 0 {
		return nil, false, ErrVentoTestSelectionDenied
	}
	last := bound.path[len(bound.path)-1]
	if last.Tag != leaf.Tag() || last.Type != leaf.Type() {
		return nil, false, ErrVentoTestSelectionDenied
	}
	_, group := leaf.(OutboundGroup)
	return bound.scope, group, nil
}
func (s *VentoTestScope) openContext(parent context.Context) (context.Context, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired.Load() || parent.Err() != nil {
		return nil, nil, ErrVentoTestSelectionDenied
	}
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(s.stop, cancel)
	return ctx, func() { stop(); cancel() }, nil
}
func (s *VentoTestScope) publish(ctx context.Context, conn io.Closer, cancel func()) (*ventoQAOpened, error) {
	if conn == nil {
		cancel()
		return nil, ErrVentoTestSelectionDenied
	}
	s.mu.Lock()
	if s.retired.Load() || ctx.Err() != nil {
		s.mu.Unlock()
		cancel()
		_ = conn.Close()
		return nil, ErrVentoTestSelectionDenied
	}
	owner := &ventoQAOpened{scope: s, conn: conn, cancel: cancel}
	s.active[owner] = struct{}{}
	s.mu.Unlock()
	return owner, nil
}
func VentoQADial(ctx context.Context, leaf Outbound, network string, destination M.Socksaddr) (net.Conn, error) {
	s, group, err := ventoQAOpenScope(ctx, leaf)
	if err != nil {
		return nil, err
	}
	if s == nil || group {
		return leaf.DialContext(ctx, network, destination)
	}
	open, cancel, err := s.openContext(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := leaf.DialContext(open, network, destination)
	if err != nil {
		cancel()
		if conn != nil {
			_ = conn.Close()
		}
		return nil, err
	}
	owner, err := s.publish(open, conn, cancel)
	if err != nil {
		return nil, err
	}
	return &ventoQATCP{Conn: conn, owner: owner}, nil
}
func VentoQAListenPacket(ctx context.Context, leaf Outbound, destination M.Socksaddr) (net.PacketConn, error) {
	s, group, err := ventoQAOpenScope(ctx, leaf)
	if err != nil {
		return nil, err
	}
	if s == nil || group {
		return leaf.ListenPacket(ctx, destination)
	}
	open, cancel, err := s.openContext(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := leaf.ListenPacket(open, destination)
	if err != nil {
		cancel()
		if conn != nil {
			_ = conn.Close()
		}
		return nil, err
	}
	owner, err := s.publish(open, conn, cancel)
	if err != nil {
		return nil, err
	}
	return &ventoQAUDP{PacketConn: conn, owner: owner}, nil
}

// QA-only router handoff. A static selector is flattened by the pinned route
// resolver, while a per-connection group remains the terminal element of the
// chain. Bind the exact chain before the ConnectionManager sees any dialer.
// Scoped custom connection handlers are intentionally unsupported here.
func VentoQABindRoute(ctx context.Context, chain []Outbound) (context.Context, Outbound, error) {
	if len(chain) == 0 {
		return ctx, nil, ErrVentoTestSelectionDenied
	}
	leaf := chain[len(chain)-1]
	bound, ok := ctx.Value(ventoTestScopeKey{}).(ventoTestSelection)
	if !ok {
		return ctx, leaf, nil
	}
	if ctx.Err() != nil || bound.scope.retired.Load() || len(bound.path) != 0 || leaf == nil {
		return ctx, nil, ErrVentoTestSelectionDenied
	}
	if _, ok := leaf.(ConnectionHandler); ok {
		return ctx, nil, ErrVentoTestSelectionDenied
	}
	if _, ok := leaf.(PacketConnectionHandler); ok {
		return ctx, nil, ErrVentoTestSelectionDenied
	}
	path := make([]VentoTestMember, 0, len(chain))
	for _, member := range chain {
		if member == nil {
			return ctx, nil, ErrVentoTestSelectionDenied
		}
		path = append(path, VentoTestMember{Tag: member.Tag(), Type: member.Type()})
	}
	_, group := leaf.(OutboundGroup)
	for _, allowed := range bound.scope.paths {
		if len(allowed) < len(path) || (group && len(allowed) == len(path)) || (!group && len(allowed) != len(path)) {
			continue
		}
		matches := true
		for i, member := range path {
			if member.Tag != allowed[i].Tag || member.Type != allowed[i].Type || (member.Type == "direct" && !allowed[i].AllowDirect) {
				matches = false
				break
			}
		}
		if matches && !bound.scope.retired.Load() {
			// Keep real leaf method sets for the actual ConnectionManager. Per-connection
			// groups retain the prior deliberately narrow wrapper until all group opens
			// can preserve native concrete protocol method sets as well.
			if group {
				return context.WithValue(ctx, ventoTestScopeKey{}, ventoTestSelection{scope: bound.scope, path: path}), &ventoQARouteOutbound{Outbound: leaf}, nil
			}
			return context.WithValue(ctx, ventoTestScopeKey{}, ventoTestSelection{scope: bound.scope, path: path}), leaf, nil
		}
	}
	return ctx, nil, ErrVentoTestSelectionDenied
}

// This wrapper is for isolated loopback fixtures, not a production substitute
// for parallel network dialers, extended interfaces or custom handlers.
// It intentionally calls the same actual-open scope guard used by groups.
type ventoQARouteOutbound struct{ Outbound }

func (o *ventoQARouteOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return VentoQADial(ctx, o.Outbound, network, destination)
}
func (o *ventoQARouteOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return VentoQAListenPacket(ctx, o.Outbound, destination)
}

// QA experiment only: the scoped fixture cannot certify early DNS resolution,
// DNS hijacking or inbound detours. Reject those paths rather than letting an
// untested path bypass the leaf-open witness. Unscoped operation is unchanged.
func VentoQARejectEarlyRoute(ctx context.Context) error {
	if _, ok := ctx.Value(ventoTestScopeKey{}).(ventoTestSelection); ok {
		return ErrVentoTestSelectionDenied
	}
	return nil
}

// QA-only per-router generation binding. TUN and routed callers may construct
// a fresh context: the owning router must not rely on the caller to carry the
// scope. An old/foreign scope with identical tags still cannot be substituted.
// A production owner must create a unique scope before its Box is started and
// retire it on source mutation; this fixture does not wire libbox or Android.
func VentoQABindIngress(ownerCtx, flowCtx context.Context) (context.Context, error) {
	if ownerCtx == nil {
		return flowCtx, nil
	}
	owner, ok := ownerCtx.Value(ventoTestScopeKey{}).(ventoTestSelection)
	if !ok {
		return flowCtx, nil
	}
	if flowCtx == nil || flowCtx.Err() != nil || ownerCtx.Err() != nil || owner.scope.retired.Load() || len(owner.path) != 0 {
		return flowCtx, ErrVentoTestSelectionDenied
	}
	if incoming, ok := flowCtx.Value(ventoTestScopeKey{}).(ventoTestSelection); ok && (incoming.scope != owner.scope || len(incoming.path) != 0) {
		return flowCtx, ErrVentoTestSelectionDenied
	}
	return owner.scope.Context(flowCtx), nil
}

// QA seam used by the exact daemon constructor test.
func VentoQAHasScope(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	_, ok := ctx.Value(ventoTestScopeKey{}).(ventoTestSelection)
	return ok
}

// Route-only QA seam. The concrete outbound and actual socket are not replaced;
// the original upstream ConnectionManager keeps its optional dial/packet and
// bufio interfaces. A scoped static leaf is admitted before dispatch and its
// raw result plus ingress are registered before handshake/payload publication.
// This does not certify kernel in-flight transmission or custom handlers.
type VentoQARouteOpen struct {
	scope  *VentoTestScope
	cancel func()
}
type ventoQARoutePair struct{ remote, ingress io.Closer }

func (p *ventoQARoutePair) Close() error { return errors.Join(p.remote.Close(), p.ingress.Close()) }
func VentoQABeginRouteOpen(ctx context.Context, dialer N.Dialer) (context.Context, *VentoQARouteOpen, error) {
	if !VentoQAHasScope(ctx) {
		return ctx, nil, nil
	}
	if _, ok := dialer.(*ventoQARouteOutbound); ok { // existing guarded per-connection group methods
		return ctx, nil, nil
	}
	leaf, ok := dialer.(Outbound)
	if !ok {
		return ctx, nil, ErrVentoTestSelectionDenied
	}
	scope, group, err := ventoQAOpenScope(ctx, leaf)
	if err != nil || scope == nil || group {
		return ctx, nil, ErrVentoTestSelectionDenied
	}
	open, cancel, err := scope.openContext(ctx)
	if err != nil {
		return ctx, nil, err
	}
	return open, &VentoQARouteOpen{scope: scope, cancel: cancel}, nil
}
func (o *VentoQARouteOpen) Finish(ctx context.Context, remote, ingress io.Closer, onClose N.CloseHandlerFunc, err error) (N.CloseHandlerFunc, error) {
	if o == nil {
		return onClose, err
	}
	if err != nil || remote == nil || ingress == nil {
		o.cancel()
		if remote != nil {
			_ = remote.Close()
		}
		if err == nil {
			err = ErrVentoTestSelectionDenied
		}
		return onClose, err
	}
	owner, err := o.scope.publish(ctx, &ventoQARoutePair{remote: remote, ingress: ingress}, o.cancel)
	if err != nil {
		return onClose, err
	}
	return N.OnceClose(func(err error) {
		_ = owner.close()
		if onClose != nil {
			onClose(err)
		}
	}), nil
}
