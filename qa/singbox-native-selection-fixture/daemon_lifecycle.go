package daemon

// Vento disposable pinned-source QA only. No libbox API or production artifact.
import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
)

var errVentoQALifecycle = errors.New("vento QA: scoped daemon lifecycle denied")

type ventoQAPlan struct {
	Version       int
	Digest        [32]byte
	Paths         [][]adapter.VentoTestMember
	fixtureVLESS  bool // internal-only exact loopback fixture constructor
	fixtureTrojan bool // internal-only exact TLS loopback fixture constructor
}

type ventoQALifecycle struct {
	owner                    context.Context
	cancel                   context.CancelFunc
	scope                    *adapter.VentoTestScope
	digest                   [32]byte
	mu                       sync.Mutex
	used, committed, retired bool
	once                     sync.Once
	closeErr                 error
	closeSeen                bool
	// Test-only, immutable before activation: holds the real instance after New.
	beforePublish func()
}

// This intentionally narrow fixture validates an immutable subset. It does
// not implement production config transcription or optional native interfaces.
func newVentoQAScopedService(options ServiceOptions, plan ventoQAPlan) (*StartedService, error) {
	if options.Context == nil || options.Context.Err() != nil ||
		adapter.VentoQAHasScope(options.Context) || options.OOMKillerEnabled ||
		plan.Version != 1 || plan.Digest == ([32]byte{}) || len(plan.Paths) == 0 || len(plan.Paths) > 1024 {
		return nil, errVentoQALifecycle
	}
	paths := make([][]adapter.VentoTestMember, 0, len(plan.Paths))
	seenPaths := make(map[string]bool)
	byTag := make(map[string]adapter.VentoTestMember)
	for _, input := range plan.Paths {
		if len(input) == 0 || len(input) > 16 {
			return nil, errVentoQALifecycle
		}
		path := append([]adapter.VentoTestMember(nil), input...)
		seen := make(map[string]bool)
		for pos, m := range path {
			group := m.Type == "selector" || m.Type == "urltest"
			leaf := m.Type == "direct" || m.Type == "socks" || (plan.fixtureVLESS && !plan.fixtureTrojan && m.Type == "vless") || (plan.fixtureTrojan && !plan.fixtureVLESS && m.Type == "trojan")
			if m.Tag == "" || len(m.Tag) > 128 || strings.TrimSpace(m.Tag) != m.Tag ||
				seen[m.Tag] || (m.Type == "direct") != m.AllowDirect ||
				(pos == len(path)-1 && !leaf) || (pos < len(path)-1 && !group) {
				return nil, errVentoQALifecycle
			}
			if prev, ok := byTag[m.Tag]; ok && prev != m {
				return nil, errVentoQALifecycle
			}
			seen[m.Tag] = true
			byTag[m.Tag] = m
		}
		key, err := json.Marshal(path)
		if err != nil || seenPaths[string(key)] {
			return nil, errVentoQALifecycle
		}
		seenPaths[string(key)] = true
		paths = append(paths, path)
	}
	ctx, cancel := context.WithCancel(options.Context)
	scope := adapter.NewVentoTestScope(paths...)
	q := &ventoQALifecycle{owner: ctx, cancel: cancel, scope: scope, digest: plan.Digest}
	options.Context = scope.Context(ctx)
	s := NewStartedService(options)
	s.ventoQA = q
	// Owner cancellation is admission revocation, not a joined Box witness.
	context.AfterFunc(ctx, q.retire)
	return s, nil
}

func (q *ventoQALifecycle) retire() {
	q.mu.Lock()
	q.retired = true
	q.mu.Unlock()
	q.once.Do(func() {
		q.cancel()
		q.scope.Retire()
	})
}

func (q *ventoQALifecycle) begin(ctx context.Context, config string, opts *OverrideOptions) error {
	q.mu.Lock()
	if q.used || q.retired || q.owner.Err() != nil {
		q.mu.Unlock()
		return errVentoQALifecycle // never disturb the already-used owner
	}
	q.used = true
	invalid := ctx == nil || ctx.Err() != nil || opts != nil || sha256.Sum256([]byte(config)) != q.digest
	if !invalid && adapter.VentoQAHasScope(ctx) {
		_, err := adapter.VentoQABindIngress(q.scope.Context(q.owner), ctx)
		invalid = err != nil
	}
	q.mu.Unlock()
	if invalid {
		q.retire()
		return errVentoQALifecycle
	}
	return nil
}

func (q *ventoQALifecycle) cancelStart() {
	q.mu.Lock()
	if q.committed {
		q.mu.Unlock()
		return
	}
	q.retired = true
	q.mu.Unlock()
	q.retire()
}

func (q *ventoQALifecycle) complete(ctx context.Context, err error) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if err != nil || ctx.Err() != nil || q.owner.Err() != nil || q.retired {
		q.retired = true
		return false
	}
	q.committed = true
	return true
}

func (q *ventoQALifecycle) recordClose(err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closeSeen = true
	if err != nil && q.closeErr == nil {
		q.closeErr = err
	}
}

func (q *ventoQALifecycle) recordedClose() (bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.closeSeen, q.closeErr
}

func (s *StartedService) StartOrReloadService(ctx context.Context, config string, opts *OverrideOptions) error {
	q := s.ventoQA
	if q == nil {
		// A caller may not smuggle a synthetic scope through the ordinary
		// constructor; the scoped lifecycle must own its token at creation.
		if adapter.VentoQAHasScope(s.ctx) {
			return errVentoQALifecycle
		}
		return s.ventoQAStartOrReloadOriginal(ctx, config, opts)
	}
	if err := q.begin(ctx, config, opts); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, q.cancelStart)
	defer stop()
	// Actual upstream code, including newInstance/Box.Start, is invoked once.
	err := s.ventoQAStartOrReloadOriginal(ctx, config, opts)
	if q.complete(ctx, err) {
		return nil
	}
	q.retire()
	closeErr := s.CloseService()
	if err == nil {
		err = errVentoQALifecycle
	}
	return errors.Join(err, closeErr)
}

func (s *StartedService) CloseService() error {
	q := s.ventoQA
	if q == nil {
		return s.ventoQACloseServiceOriginal()
	}
	// Close admission before interrupt/join, including within startup.
	q.retire()
	err := s.ventoQACloseServiceOriginal()
	_, previous := q.recordedClose()
	return errors.Join(err, previous)
}
