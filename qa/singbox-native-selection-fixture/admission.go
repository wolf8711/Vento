package adapter

// Vento QA experiment only. This file is copied into a disposable pinned
// upstream checkout by CI. It is not part of the production native library.
// The scope guards a synchronous group resolution, not the complete routing
// lifecycle. In-flight dials, connection revocation, DNS, detours and static
// route admission are intentionally not implemented or certified here.
import (
	"context"
	"errors"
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
}

type ventoTestScopeKey struct{}
type ventoTestSelection struct {
	scope *VentoTestScope
	path  []VentoTestMember
}

func NewVentoTestScope(paths ...[]VentoTestMember) *VentoTestScope {
	s := &VentoTestScope{}
	for _, p := range paths {
		s.paths = append(s.paths, append([]VentoTestMember(nil), p...))
	}
	return s
}

func (s *VentoTestScope) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, ventoTestScopeKey{}, ventoTestSelection{scope: s})
}

func (s *VentoTestScope) Retire() { s.retired.Store(true) }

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
