package dns

// QA-only Router entry. No runtime Android or TUN/hijack authorization.
import (
	"context"
	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"reflect"
)

func ventoQABoundTransport(transport adapter.DNSTransport) bool {
	bound, ok := transport.(interface{ VentoQADNSBound() bool })
	return ok && bound.VentoQADNSBound()
}

func (r *Router) ventoQAPrepareDNS(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions) (context.Context, func(), bool, error) {
	ownerScoped := adapter.VentoQAHasScope(r.ctx)
	if !ownerScoped {
		if adapter.VentoQAHasScope(ctx) || ventoQABoundTransport(options.Transport) {
			return ctx, nil, true, adapter.ErrVentoTestSelectionDenied
		}
		return ctx, nil, false, nil
	}
	// No fallback, shared client, resolver discovery, cache, TTL or strategy
	// rewriting. Reject semantics which the direct scoped TCP seam cannot honor.
	if options.Strategy != C.DomainStrategyAsIS || options.LookupStrategy != C.DomainStrategyAsIS ||
		options.RewriteTTL != nil || options.Timeout != 0 || options.ClientSubnet.IsValid() || options.RemoveClientSubnet ||
		message == nil || message.Response || message.Opcode != mDNS.OpcodeQuery || len(message.Question) != 1 ||
		message.Question[0].Name == "" || isResolverDiscoveryQuery(message.Question[0]) {
		return ctx, nil, true, adapter.ErrVentoTestSelectionDenied
	}
	bound, err := adapter.VentoQABindIngress(r.ctx, ctx)
	if err != nil {
		return ctx, nil, true, err
	}
	// Also cancel on the owner's parent context (not only the request parent).
	// Scope retirement itself is handled by the actual TCP transport lease.
	callCtx, cancel := context.WithCancel(adapter.VentoQADNSWithOwner(bound, r.ctx))
	stop := context.AfterFunc(r.ctx, cancel)
	cleanup := func() { stop(); cancel() }
	if err = r.ventoQAValidateDNS(callCtx, options.Transport); err != nil {
		cleanup()
		return ctx, nil, true, err
	}
	return callCtx, cleanup, true, nil
}

func (r *Router) ventoQAValidateDNS(ctx context.Context, transport adapter.DNSTransport) error {
	r.rulesAccess.RLock()
	defer r.rulesAccess.RUnlock()
	if r.closing || r.ctx.Err() != nil {
		return adapter.ErrVentoTestSelectionDenied
	}
	return adapter.VentoQADNSRouterValidate(ctx, transport)
}

func (r *Router) ventoQAFinishDNS(ctx context.Context, transport adapter.DNSTransport, response *mDNS.Msg, err error) (*mDNS.Msg, error) {
	if denied := r.ventoQAValidateDNS(ctx, transport); denied != nil {
		return nil, denied
	}
	if err != nil {
		return nil, err
	}
	if response == nil {
		return nil, adapter.ErrVentoTestSelectionDenied
	}
	return response, nil
}

// QA-only constructor: the actual Router and reverse mapping are initialized,
// then the shared client is deliberately absent. Any accidental call into the
// normal client/rules path will fail the test, not silently use a stub.
func VentoQANewDNSRouterFixture(owner context.Context) (*Router, error) {
	r, err := NewRouter(owner, log.NewNOPFactory(), option.DNSOptions{RawDNSOptions: option.RawDNSOptions{ReverseMapping: true}})
	if err != nil {
		return nil, err
	}
	r.client = nil
	return r, nil
}

// Only a Router initialized from the exact owner context is eligible for
// the QA packet writer grant; a different child of the same scope is not it.
func (r *Router) VentoQAHijackOwner(owner context.Context) bool {
	return owner != nil && reflect.ValueOf(owner).Kind() == reflect.Ptr && r.ctx == owner && owner.Err() == nil
}
