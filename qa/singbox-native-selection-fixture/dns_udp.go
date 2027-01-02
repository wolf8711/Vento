package transport

// QA-only explicit source-bound connected UDP DNS. No multiplexer, probe,
// shared UDP size mutation, fallback to TCP or automatic destination change.
import (
	"context"
	"errors"
	"io"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	N "github.com/sagernet/sing/common/network"
)

func (t *UDPTransport) VentoQABindScope(scope *adapter.VentoTestScope, leaf adapter.Outbound) error {
	if d, ok := t.dialer.(*dialer.DetourDialer); !ok || !d.VentoQADNSExplicitLeaf(leaf) {
		return adapter.ErrVentoTestSelectionDenied
	}
	return t.ventoQABinding.Bind(scope, t, t.dialer, leaf, t.serverAddr, N.NetworkUDP)
}
func (t *UDPTransport) VentoQADNSBound() bool { return t.ventoQABinding.Bound() }
func (t *UDPTransport) ventoQABegin(ctx context.Context) (context.Context, *adapter.VentoQADNSLease, bool, error) {
	return t.ventoQABinding.Begin(ctx, t, t.dialer, t.serverAddr, N.NetworkUDP)
}
func (t *UDPTransport) ventoQAExchange(ctx context.Context, l *adapter.VentoQADNSLease, msg *mDNS.Msg) (response *mDNS.Msg, err error) {
	defer func() {
		err = l.Finish(err)
		if err != nil {
			response = nil
		}
	}()
	if !l.Valid() || !ventoQAQuestion(msg) {
		return nil, adapter.ErrVentoTestSelectionDenied
	}
	// DNS's UDP size and PackBuffer belong to a different shared multiplexer.
	// Pack independently before opening a socket and enforce IPv4 UDP bounds.
	raw, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > 65507 {
		return nil, errors.New("vento QA: UDP DNS request too large")
	}
	conn, err := t.dialer.DialContext(ctx, N.NetworkUDP, t.serverAddr)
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
	n, err := conn.Write(raw)
	if err != nil {
		return nil, err
	}
	if n != len(raw) {
		return nil, io.ErrShortWrite
	}
	// Read one full datagram. No accepting truncated buffers or silently
	// switching protocol/endpoint when the response has the TC bit.
	buf := make([]byte, 65536)
	n, err = conn.Read(buf)
	if err != nil {
		return nil, err
	}
	if n <= 0 || n > 65507 {
		return nil, errors.New("vento QA: UDP DNS response size")
	}
	response = new(mDNS.Msg)
	if err = response.Unpack(buf[:n]); err != nil {
		return nil, err
	}
	if !ventoQAResponse(msg, response) {
		return nil, errors.New("vento QA: scoped UDP DNS response mismatch")
	}
	return response, nil
}
