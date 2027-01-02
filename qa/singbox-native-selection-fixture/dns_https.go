package transport

// Disposable QA only; deliberately narrow HTTPS constructor. Generic DoH,
// ECH, TLS fallback and arbitrary TLS wrappers cannot acquire a scoped grant.
import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	boxDNS "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/http2"
)

type ventoQAHTTPSConfig struct {
	base      *dialer.DetourDialer
	endpoint  M.Socksaddr
	wrapper   N.Dialer
	url       string
	authority string
	tls       *stdtls.Config
}

// The explicit constructor knows the TLS options before any TLS initialization.
// An allowlist, not a blacklist, also denies newly added fields by default.
// Admit precisely one explicit ALPN; no negotiated fallback or mixed modes.
func VentoQANewHTTPS(ctx context.Context, a boxDNS.TransportAdapter, logger log.ContextLogger, candidate N.Dialer, endpoint M.Socksaddr, destination url.URL, options option.OutboundTLSOptions) (*HTTPSTransport, error) {
	deny := adapter.ErrVentoTestSelectionDenied
	base, exact := candidate.(*dialer.DetourDialer)
	if !exact || base == nil || !endpoint.Addr.IsLoopback() || endpoint.Port == 0 || endpoint.Fqdn != "" || options.ServerName == "" || !options.Enabled || options.RecordFragment == nil || *options.RecordFragment || len(options.ALPN) != 1 || (options.ALPN[0] != "http/1.1" && options.ALPN[0] != "h2") {
		return nil, deny
	}
	allowed := option.OutboundTLSOptions{Enabled: true, Engine: options.Engine, ServerName: options.ServerName, ALPN: options.ALPN, Certificate: options.Certificate, RecordFragment: options.RecordFragment}
	if options.Engine != "" && options.Engine != "go" || !reflect.DeepEqual(options, allowed) || destination.Scheme != "https" || destination.User != nil || destination.Opaque != "" || destination.Fragment != "" || destination.RawQuery != "" || destination.Path == "" || !strings.EqualFold(destination.Hostname(), options.ServerName) || destination.Port() != strconv.Itoa(int(endpoint.Port)) {
		return nil, deny
	}
	cfg, err := boxTLS.NewSTDClient(ctx, logger, options.ServerName, options)
	if err != nil {
		return nil, err
	}
	std, err := cfg.STDConfig()
	if err != nil || std == nil || std.InsecureSkipVerify || std.VerifyConnection != nil || std.VerifyPeerCertificate != nil || std.ServerName != options.ServerName {
		return nil, deny
	}
	private := std.Clone()
	private.NextProtos = []string{options.ALPN[0]}
	if private.RootCAs != nil {
		private.RootCAs = private.RootCAs.Clone()
	}
	private.ClientSessionCache = nil
	private.SessionTicketsDisabled = true
	private.MinVersion = stdtls.VersionTLS12
	target := destination
	t := NewHTTPSRaw(a, logger, base, &target, http.Header{}, endpoint, cfg)
	t.ventoQAHTTPS = &ventoQAHTTPSConfig{base: base, endpoint: endpoint, wrapper: t.dialer, url: target.String(), authority: target.Host, tls: private}
	return t, nil
}

func (t *HTTPSTransport) VentoQABindScope(scope *adapter.VentoTestScope, leaf adapter.Outbound) error {
	cfg := t.ventoQAHTTPS
	if cfg == nil || t.dialer != cfg.wrapper || t.serverAddr != cfg.endpoint || t.destination.String() != cfg.url || !cfg.base.VentoQADNSExplicitLeaf(leaf) {
		return adapter.ErrVentoTestSelectionDenied
	}
	return t.ventoQABinding.Bind(scope, t, cfg.base, leaf, cfg.endpoint, N.NetworkTCP)
}
func (t *HTTPSTransport) VentoQADNSBound() bool { return t.ventoQABinding.Bound() }
func (t *HTTPSTransport) ventoQABegin(ctx context.Context) (context.Context, *adapter.VentoQADNSLease, bool, error) {
	cfg := t.ventoQAHTTPS
	if cfg == nil || t.dialer != cfg.wrapper || t.serverAddr != cfg.endpoint || t.destination.String() != cfg.url {
		return t.ventoQABinding.Begin(ctx, t, t.dialer, t.serverAddr, N.NetworkTCP)
	}
	return t.ventoQABinding.Begin(ctx, t, cfg.base, cfg.endpoint, N.NetworkTCP)
}
func (t *HTTPSTransport) ventoQAExchange(ctx context.Context, l *adapter.VentoQADNSLease, msg *mDNS.Msg) (response *mDNS.Msg, err error) {
	defer func() {
		err = l.Finish(err)
		if err != nil {
			response = nil
		}
	}()
	cfg := t.ventoQAHTTPS
	if cfg == nil || !l.Valid() || !ventoQAQuestion(msg) {
		return nil, adapter.ErrVentoTestSelectionDenied
	}
	q := msg.Copy()
	q.Id = 0
	q.Compress = true
	wire, err := q.Pack()
	if err != nil {
		return nil, err
	}
	if len(wire) == 0 || len(wire) > 65535 {
		return nil, errors.New("vento QA: DoH request size")
	}
	// Dial and handshake synchronously so a canceled HTTP RoundTrip cannot
	// leave a background dial holding an admitted lease. One exact socket.
	raw, err := cfg.base.DialContext(ctx, N.NetworkTCP, cfg.endpoint)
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
	conn := stdtls.Client(raw, cfg.tls.Clone())
	if err = conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	if conn.ConnectionState().NegotiatedProtocol != cfg.tls.NextProtos[0] || !l.Valid() {
		return nil, adapter.ErrVentoTestSelectionDenied
	}
	// A private transport gets this already verified socket once. No redirect,
	// alternate resolution, default proxy, shared idle pool or TLS fallback.
	var used atomic.Bool
	transport := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, adapter.ErrVentoTestSelectionDenied
		},
		DialTLSContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			if network != "tcp" || addr != cfg.authority || !l.Valid() || !used.CompareAndSwap(false, true) {
				return nil, adapter.ErrVentoTestSelectionDenied
			}
			return conn, nil
		}}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.url, bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", MimeType)
	request.Header.Set("Accept", MimeType)
	var result *http.Response
	if cfg.tls.NextProtos[0] == "h2" {
		// Single already authenticated socket. ClientConn avoids Transport pool,
		// redial, retry via another peer or fallback to HTTP/1.1.
		h2 := &http2.Transport{DisableCompression: true, MaxHeaderListSize: 32768}
		cc, e := h2.NewClientConn(conn)
		if e != nil {
			return nil, e
		}
		defer cc.Close()
		if !l.Valid() {
			return nil, adapter.ErrVentoTestSelectionDenied
		}
		result, err = cc.RoundTrip(request)
	} else {
		result, err = transport.RoundTrip(request)
	}
	if err != nil {
		return nil, err
	}
	defer result.Body.Close()
	typ, _, err := mime.ParseMediaType(result.Header.Get("Content-Type"))
	if err != nil || typ != MimeType || result.StatusCode != http.StatusOK || result.ContentLength > 65535 || result.Header.Get("Content-Encoding") != "" {
		return nil, errors.New("vento QA: DoH response headers")
	}
	reply, err := io.ReadAll(io.LimitReader(result.Body, 65536))
	if err != nil {
		return nil, err
	}
	if len(reply) == 0 || len(reply) > 65535 {
		return nil, errors.New("vento QA: DoH response size")
	}
	response = new(mDNS.Msg)
	if err = response.Unpack(reply); err != nil {
		return nil, err
	}
	if !ventoQAResponse(q, response) {
		return nil, errors.New("vento QA: DoH response mismatch")
	}
	response.Id = msg.Id
	return response, nil
}
