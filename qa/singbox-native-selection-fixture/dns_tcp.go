package transport

import (
	"context"
	"errors"
	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	N "github.com/sagernet/sing/common/network"
	"strings"
)

// QA-only opt-in for the actual TCP transport. The runtime entry remains
// unexposed; all earlier scoped route DNS/hijack denials stay in force.
func (t *TCPTransport) VentoQABindScope(scope *adapter.VentoTestScope, leaf adapter.Outbound) error {
	if d, ok := t.dialer.(*dialer.DetourDialer); !ok || !d.VentoQADNSExplicitLeaf(leaf) {
		return adapter.ErrVentoTestSelectionDenied
	}
	return t.ventoQABinding.Bind(scope, t, t.dialer, leaf, t.serverAddr, N.NetworkTCP)
}
func (t *TCPTransport) ventoQABegin(ctx context.Context) (context.Context, *adapter.VentoQADNSLease, bool, error) {
	return t.ventoQABinding.Begin(ctx, t, t.dialer, t.serverAddr, N.NetworkTCP)
}
func ventoQAQuestion(msg *mDNS.Msg) bool {
	return msg != nil && !msg.Response && msg.Opcode == mDNS.OpcodeQuery && len(msg.Question) == 1 && msg.Question[0].Name != ""
}
func ventoQAResponse(q, r *mDNS.Msg) bool {
	if r == nil || !r.Response || r.Id != q.Id || r.Opcode != q.Opcode || r.Truncated || len(r.Question) != 1 {
		return false
	}
	a, b := q.Question[0], r.Question[0]
	return strings.EqualFold(a.Name, b.Name) && a.Qtype == b.Qtype && a.Qclass == b.Qclass
}
func (t *TCPTransport) ventoQAExchange(ctx context.Context, l *adapter.VentoQADNSLease, msg *mDNS.Msg) (response *mDNS.Msg, err error) {
	defer func() {
		err = l.Finish(err)
		if err != nil {
			response = nil
		}
	}()
	if !l.Valid() || !ventoQAQuestion(msg) {
		return nil, adapter.ErrVentoTestSelectionDenied
	}
	conn, err := t.dialer.DialContext(ctx, N.NetworkTCP, t.serverAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err = conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	if !l.Valid() {
		return nil, adapter.ErrVentoTestSelectionDenied
	}
	if err = WriteMessage(conn, msg.Id, msg); err != nil {
		return nil, err
	}
	response, err = ReadMessage(conn)
	if err != nil {
		return nil, err
	}
	if !ventoQAResponse(msg, response) {
		return nil, errors.New("vento QA: scoped DNS response mismatch")
	}
	return response, nil
}

func (t *TCPTransport) VentoQADNSBound() bool { return t.ventoQABinding.Bound() }
