package adapter

// Disposable QA binding only. The bounded ring belongs to one native scope;
// it records fixed fixture tags and error classes, never addresses or secrets.
import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	N "github.com/sagernet/sing/common/network"
)

func ventoQATraceTag(tag string) string {
	switch tag {
	case "auto", "proxy", "peer-a", "peer-b", "peer-c", "vento-member-0", "vento-member-1":
		return tag
	}
	return "other"
}
func ventoQATraceErr(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, ErrVentoTestSelectionDenied):
		return "denied"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "other_error"
}
func VentoQATrace(ctx context.Context, event, tag string, value int, err error) {
	if ctx == nil {
		return
	}
	bound, ok := ctx.Value(ventoTestScopeKey{}).(ventoTestSelection)
	if !ok || bound.scope == nil {
		return
	}
	s := bound.scope
	s.qaTraceMu.Lock()
	defer s.qaTraceMu.Unlock()
	if len(s.qaTrace) >= 512 {
		s.qaTraceDropped++
		return
	}
	s.qaTrace = append(s.qaTrace, fmt.Sprintf("seq=%d ns=%d event=%s tag=%s value=%d error=%s ctx=%s", len(s.qaTrace), time.Now().UnixNano(), event, ventoQATraceTag(tag), value, ventoQATraceErr(err), ventoQATraceErr(ctx.Err())))
}
func VentoQAProbeTrace(ctx context.Context, event string, detour N.Dialer, elapsed time.Duration, err error) {
	if !VentoQAHasScope(ctx) {
		return
	}
	leaf, ok := detour.(Outbound)
	if !ok {
		return
	}
	VentoQATrace(ctx, event, leaf.Tag(), int(elapsed/time.Millisecond), err)
}
func (s *VentoTestScope) VentoQATraceText() string {
	s.qaTraceMu.Lock()
	defer s.qaTraceMu.Unlock()
	return strings.Join(s.qaTrace, "\n") + fmt.Sprintf("\ndropped=%d", s.qaTraceDropped)
}
