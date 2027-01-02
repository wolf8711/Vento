package transport

// Isolated QA only: a scoped DoT query uses one authenticated exact socket,
// never the shared upstream TLS multiplexer or alternate resolver.
import (
	"context"
	stdtls "crypto/tls"
	"errors"
	"reflect"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	boxDNS "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type ventoQATLSConfig struct {
	base     *dialer.DetourDialer
	endpoint M.Socksaddr
	wrapper  boxTLS.Dialer
	tls      *stdtls.Config
	alpn     string
}

func VentoQANewTLS(ctx context.Context, a boxDNS.TransportAdapter, logger log.ContextLogger, candidate N.Dialer, endpoint M.Socksaddr, options option.OutboundTLSOptions) (*TLSTransport, error) {
	deny := adapter.ErrVentoTestSelectionDenied
	base, exact := candidate.(*dialer.DetourDialer)
	if !exact || base == nil || !endpoint.Addr.IsLoopback() || endpoint.Port == 0 || endpoint.Fqdn != "" || options.ServerName == "" || !options.Enabled || options.RecordFragment == nil || *options.RecordFragment || len(options.ALPN) > 1 || len(options.ALPN) == 1 && options.ALPN[0] != "dot" {
		return nil, deny
	}
	allowed := option.OutboundTLSOptions{Enabled: true, Engine: options.Engine, ServerName: options.ServerName, ALPN: options.ALPN, Certificate: options.Certificate, RecordFragment: options.RecordFragment}
	if options.Engine != "" && options.Engine != "go" || !reflect.DeepEqual(options, allowed) {
		return nil, deny
	}
	cfg, e := boxTLS.NewSTDClient(ctx, logger, options.ServerName, options)
	if e != nil {
		return nil, e
	}
	std, e := cfg.STDConfig()
	if e != nil || std == nil || std.InsecureSkipVerify || std.VerifyConnection != nil || std.VerifyPeerCertificate != nil || std.ServerName != options.ServerName {
		return nil, deny
	}
	private := std.Clone()
	private.NextProtos = append([]string(nil), options.ALPN...)
	if private.RootCAs != nil {
		private.RootCAs = private.RootCAs.Clone()
	}
	private.ClientSessionCache = nil
	private.SessionTicketsDisabled = true
	private.MinVersion = stdtls.VersionTLS12
	alpn := ""
	if len(options.ALPN) == 1 {
		alpn = options.ALPN[0]
	}
	t := NewTLSRaw(logger, a, base, endpoint, cfg)
	t.ventoQATLS = &ventoQATLSConfig{base: base, endpoint: endpoint, wrapper: t.dialer, tls: private, alpn: alpn}
	return t, nil
}
func (t *TLSTransport) VentoQABindScope(scope *adapter.VentoTestScope, leaf adapter.Outbound) error {
	c := t.ventoQATLS
	if c == nil || t.dialer != c.wrapper || t.serverAddr != c.endpoint || !c.base.VentoQADNSExplicitLeaf(leaf) {
		return adapter.ErrVentoTestSelectionDenied
	}
	return t.ventoQABinding.Bind(scope, t, c.base, leaf, c.endpoint, N.NetworkTCP)
}
func (t *TLSTransport) VentoQADNSBound() bool { return t.ventoQABinding.Bound() }
func (t *TLSTransport) ventoQABegin(ctx context.Context) (context.Context, *adapter.VentoQADNSLease, bool, error) {
	c := t.ventoQATLS
	if c == nil || t.dialer != c.wrapper || t.serverAddr != c.endpoint {
		return t.ventoQABinding.Begin(ctx, t, t.dialer, t.serverAddr, N.NetworkTCP)
	}
	return t.ventoQABinding.Begin(ctx, t, c.base, c.endpoint, N.NetworkTCP)
}
func (t *TLSTransport) ventoQAExchange(ctx context.Context, l *adapter.VentoQADNSLease, msg *mDNS.Msg) (response *mDNS.Msg, err error) {
	defer func() {
		err = l.Finish(err)
		if err != nil {
			response = nil
		}
	}()
	c := t.ventoQATLS
	if c == nil || !l.Valid() || !ventoQAQuestion(msg) {
		return nil, adapter.ErrVentoTestSelectionDenied
	}
	raw, err := c.base.DialContext(ctx, N.NetworkTCP, c.endpoint)
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if err = raw.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}
	if !l.Valid() {
		return nil, adapter.ErrVentoTestSelectionDenied
	}
	conn := stdtls.Client(raw, c.tls.Clone())
	if err = conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if conn.ConnectionState().NegotiatedProtocol != c.alpn || !l.Valid() {
		return nil, adapter.ErrVentoTestSelectionDenied
	}
	q := msg.Copy()
	// RFC7858 allows full original transaction ID; avoid using mux ID state.
	if err = WriteMessage(conn, q.Id, q); err != nil {
		return nil, err
	}
	response, err = ReadMessage(conn)
	if err != nil {
		return nil, err
	}
	if !ventoQAResponse(q, response) {
		return nil, errors.New("vento QA: DoT response mismatch")
	}
	return response, nil
}
