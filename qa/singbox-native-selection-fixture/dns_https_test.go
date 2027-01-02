package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	boxDNS "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

type ventoQADoHPeer struct {
	server                            *httptest.Server
	endpoint                          M.Socksaddr
	roots                             string
	requests, opened, closed, invalid atomic.Int32
	seen                              chan struct{}
}

func newVentoQADoHPeer(t *testing.T, label, mode string) *ventoQADoHPeer {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"same.fixture.invalid"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	p := &ventoQADoHPeer{roots: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), seen: make(chan struct{}, 8)}
	p.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.requests.Add(1)
		body, e := io.ReadAll(io.LimitReader(r.Body, 65536))
		q := new(mDNS.Msg)
		if e != nil || q.Unpack(body) != nil || q.Id != 0 || len(q.Question) != 1 || q.Question[0].Name != "same.fixture.invalid." || q.Question[0].Qtype != mDNS.TypeTXT || r.Method != "POST" || r.URL.Path != "/dns-query" || r.Host != "same.fixture.invalid:"+fmt.Sprint(p.endpoint.Port) || r.ProtoMajor != 1 || r.Header.Get("Content-Type") != MimeType {
			p.invalid.Add(1)
			w.WriteHeader(400)
			return
		}
		p.seen <- struct{}{}
		w.Header().Set("Content-Type", MimeType)
		if mode == "held-body" {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		if mode == "wrong-type" {
			w.Header().Set("Content-Type", "text/html")
		}
		if mode == "redirect" {
			w.Header().Set("Location", "https://127.0.0.1:1/other")
			w.WriteHeader(302)
			return
		}
		if mode == "status" {
			w.WriteHeader(503)
			return
		}
		if mode == "oversize" {
			w.Header().Set("Content-Length", "65536")
			_, _ = w.Write(make([]byte, 65536))
			return
		}
		if mode == "chunked-oversize" {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			_, _ = w.Write(make([]byte, 65536))
			return
		}
		if mode == "malformed" {
			_, _ = w.Write([]byte{1, 2, 3})
			return
		}
		reply := new(mDNS.Msg)
		reply.SetReply(q)
		reply.Answer = []mDNS.RR{&mDNS.TXT{Hdr: mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeTXT, Class: mDNS.ClassINET, Ttl: 1}, Txt: []string{label}}}
		switch mode {
		case "wrong-id":
			reply.Id = 1
		case "wrong-question":
			reply.Question[0].Name = "other.invalid."
		case "wrong-qr":
			reply.Response = false
		case "truncated":
			reply.Truncated = true
		}
		wire, e := reply.Pack()
		if e != nil {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write(wire)
	}))
	p.server.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			p.opened.Add(1)
		case http.StateClosed:
			p.closed.Add(1)
		}
	}
	p.server.TLS = &stdtls.Config{Certificates: []stdtls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"http/1.1"}}
	p.endpoint = M.ParseSocksaddr(p.server.Listener.Addr().String())
	p.server.StartTLS()
	t.Cleanup(p.server.Close)
	return p
}
func ventoQADoHOptions(p *ventoQADoHPeer) option.OutboundTLSOptions {
	off := false
	return option.OutboundTLSOptions{Enabled: true, ServerName: "same.fixture.invalid", ALPN: []string{"http/1.1"}, Certificate: []string{p.roots}, RecordFragment: &off}
}
func ventoQADoHMake(t *testing.T, p *ventoQADoHPeer, opts option.OutboundTLSOptions) (*HTTPSTransport, *adapter.VentoTestScope, *ventoQADNSLeaf, *ventoQADNSManager) {
	t.Helper()
	leaf := &ventoQADNSLeaf{endpoint: p.endpoint}
	m := &ventoQADNSManager{leaf: leaf, fallback: leaf}
	s := adapter.NewVentoTestScope([]adapter.VentoTestMember{{Tag: leaf.Tag(), Type: leaf.Type()}})
	t.Cleanup(s.Retire)
	target := url.URL{Scheme: "https", Host: fmt.Sprintf("same.fixture.invalid:%d", p.endpoint.Port), Path: "/dns-query"}
	tr, e := VentoQANewHTTPS(context.Background(), boxDNS.NewTransportAdapter(C.DNSTypeHTTPS, "same-resolver", nil), log.NewNOPFactory().NewLogger("qa"), dialer.NewDetour(m, leaf.Tag(), false), p.endpoint, target, opts)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(tr.Reset)
	if e = tr.VentoQABindScope(s, leaf); e != nil {
		t.Fatal(e)
	}
	return tr, s, leaf, m
}
func ventoQADoHAsync(t *HTTPSTransport, ctx context.Context, q *mDNS.Msg) <-chan ventoQADNSResult {
	ch := make(chan ventoQADNSResult, 2)
	t.ExchangeAsync(ctx, q, func(r *mDNS.Msg, e error) { ch <- ventoQADNSResult{r, e} })
	return ch
}
func TestVentoQAScopedDoHIsolation(t *testing.T) {
	a, b := newVentoQADoHPeer(t, "A", "normal"), newVentoQADoHPeer(t, "B", "normal")
	ta, sa, la, ma := ventoQADoHMake(t, a, ventoQADoHOptions(a))
	tb, sb, lb, mb := ventoQADoHMake(t, b, ventoQADoHOptions(b))
	origTransport := ta.transport
	origReset := ta.transportResetAt
	q := ventoQADNSQuery()
	r, e := ta.Exchange(sa.Context(context.Background()), q)
	ventoQADNSRequire(t, r, e, "A")
	if r.Id != 500 || q.Id != 500 {
		t.Fatal("wire ID leaked back")
	}
	out := ventoQADNSJoin(t, ventoQADoHAsync(tb, sb.Context(context.Background()), q))
	ventoQADNSRequire(t, out.r, out.err, "B")
	r, e = ta.Exchange(sa.Context(context.Background()), q)
	ventoQADNSRequire(t, r, e, "A")
	for _, x := range []struct {
		p *ventoQADoHPeer
		n int32
	}{{a, 2}, {b, 1}} {
		ventoQAWait(t, "exact socket closure", func() bool { return x.p.closed.Load() == x.n })
		if x.p.requests.Load() != x.n || x.p.opened.Load() != x.n || x.p.invalid.Load() != 0 {
			t.Fatal("unexpected socket/request")
		}
	}
	if ta.transport != origTransport || ta.transportResetAt != origReset || ta.fallback.Load() || la.calls.Load() != 2 || lb.calls.Load() != 1 || ma.defaults.Load()+mb.defaults.Load() != 0 {
		t.Fatal("shared pool or fallback touched")
	}
	fmt.Println("VENTO_QA_DOH_ISOLATION_PASS exact_queries=3 exact_closed=3 same_tags=2 default=0")
}
func TestVentoQAScopedDoHWrongResponse(t *testing.T) {
	for _, mode := range []string{"wrong-id", "wrong-question", "wrong-qr", "truncated", "wrong-type", "redirect", "status", "oversize", "chunked-oversize", "malformed", "wrong-cert"} {
		t.Run(mode, func(t *testing.T) {
			p := newVentoQADoHPeer(t, "A", mode)
			opts := ventoQADoHOptions(p)
			if mode == "wrong-cert" {
				other := newVentoQADoHPeer(t, "B", "normal")
				opts.Certificate = []string{other.roots}
			}
			tr, s, l, m := ventoQADoHMake(t, p, opts)
			r, e := tr.Exchange(s.Context(context.Background()), ventoQADNSQuery())
			if e == nil || r != nil {
				t.Fatal("accepted invalid DoH reply or cert")
			}
			want := int32(1)
			if mode == "wrong-cert" {
				want = 0
			}
			ventoQAWait(t, "closed", func() bool { return p.closed.Load() == 1 })
			if p.requests.Load() != want || p.opened.Load() != 1 || p.invalid.Load() != 0 || l.calls.Load() != 1 || m.defaults.Load() != 0 {
				t.Fatal("unexpected fallback or wire witness")
			}
			fmt.Println("VENTO_QA_DOH_WRONG_PASS mode=" + mode)
		})
	}
}
func TestVentoQAScopedDoHDenied(t *testing.T) {
	p := newVentoQADoHPeer(t, "A", "normal")
	tr, s, l, m := ventoQADoHMake(t, p, ventoQADoHOptions(p))
	q := ventoQADNSQuery()
	r, e := tr.Exchange(context.Background(), q)
	ventoQADNSDeny(t, r, e)
	fresh := adapter.NewVentoTestScope([]adapter.VentoTestMember{{Tag: l.Tag(), Type: l.Type()}})
	defer fresh.Retire()
	r, e = tr.Exchange(fresh.Context(context.Background()), q)
	ventoQADNSDeny(t, r, e)
	ctx := s.Context(context.Background())
	m.set(&ventoQADNSLeaf{endpoint: p.endpoint})
	r, e = tr.Exchange(ctx, q)
	ventoQADNSDeny(t, r, e)
	m.set(l)
	target := url.URL{Scheme: "https", Host: fmt.Sprintf("same.fixture.invalid:%d", p.endpoint.Port), Path: "/dns-query"}
	lg := log.NewNOPFactory().NewLogger("qa")
	base := dialer.NewDetour(m, l.Tag(), false)
	for _, mode := range []string{"insecure", "ech", "fragment", "h2", "mismatch", "default-record"} {
		op := ventoQADoHOptions(p)
		d := target
		switch mode {
		case "insecure":
			op.Insecure = true
		case "ech":
			op.ECH = &option.OutboundECHOptions{Enabled: true}
		case "fragment":
			op.Fragment = true
		case "h2":
			op.ALPN = []string{"h2"}
		case "mismatch":
			d.Host = "other.invalid:443"
		case "default-record":
			op.RecordFragment = nil
		}
		_, e := VentoQANewHTTPS(context.Background(), boxDNS.NewTransportAdapter(C.DNSTypeHTTPS, "same-resolver", nil), lg, base, p.endpoint, d, op)
		if e == nil {
			t.Fatal("accepted options " + mode)
		}
	}
	// Ordinary/raw TLS wrapper cannot gain authority, even with compatible options.
	ordinaryCfg, e := boxTLS.NewSTDClient(context.Background(), lg, "same.fixture.invalid", ventoQADoHOptions(p))
	if e != nil {
		t.Fatal(e)
	}
	raw := NewHTTPSRaw(boxDNS.NewTransportAdapter(C.DNSTypeHTTPS, "same-resolver", nil), lg, base, &target, http.Header{}, p.endpoint, ordinaryCfg)
	defer raw.Reset()
	if e = raw.VentoQABindScope(fresh, l); e == nil {
		t.Fatal("raw wrapper admitted")
	}
	r, e = raw.Exchange(fresh.Context(context.Background()), q)
	ventoQADNSDeny(t, r, e)
	s.Retire()
	r, e = tr.Exchange(ctx, q)
	ventoQADNSDeny(t, r, e)
	if p.opened.Load() != 0 || l.calls.Load() != 0 || m.defaults.Load() != 0 {
		t.Fatal("denied network attempted")
	}
	fmt.Println("VENTO_QA_DOH_DENIED_PASS no_socket=1 unsupported=6 raw=1")
}
func TestVentoQAScopedDoHRetirement(t *testing.T) {
	for _, mode := range []string{"caller", "owner", "scope"} {
		t.Run(mode, func(t *testing.T) {
			p := newVentoQADoHPeer(t, "A", "held-body")
			tr, s, l, m := ventoQADoHMake(t, p, ventoQADoHOptions(p))
			caller, cancel := context.WithCancel(s.Context(context.Background()))
			defer cancel()
			owner, stop := context.WithCancel(context.Background())
			defer stop()
			ctx := adapter.VentoQADNSWithOwner(caller, owner)
			// Owner cancellation is routed through Router's cancellation gate in
			// production entry; mirror the wakeup plus exact owner witness here.
			wake := context.AfterFunc(owner, cancel)
			defer wake()
			ch := ventoQADoHAsync(tr, ctx, ventoQADNSQuery())
			select {
			case <-p.seen:
			case <-time.After(2 * time.Second):
				t.Fatal("DoH body not entered")
			}
			r, e := tr.Exchange(s.Context(context.Background()), ventoQADNSQuery())
			ventoQADNSDeny(t, r, e)
			switch mode {
			case "caller":
				cancel()
			case "owner":
				stop()
			case "scope":
				s.Retire()
			}
			out := ventoQADNSJoin(t, ch)
			ventoQADNSDeny(t, out.r, out.err)
			ventoQAWait(t, "held closure", func() bool { return p.closed.Load() == 1 })
			if p.requests.Load() != 1 || l.calls.Load() != 1 || m.defaults.Load() != 0 {
				t.Fatal("extra request")
			}
			fmt.Println("VENTO_QA_DOH_RETIRED_PASS mode=" + mode)
		})
	}
}
func TestVentoQAOrdinaryDoHBaseline(t *testing.T) {
	p := newVentoQADoHPeer(t, "A", "normal")
	leaf := &ventoQADNSLeaf{endpoint: p.endpoint}
	m := &ventoQADNSManager{leaf: leaf, fallback: leaf}
	lg := log.NewNOPFactory().NewLogger("qa")
	cfg, e := boxTLS.NewSTDClient(context.Background(), lg, "same.fixture.invalid", ventoQADoHOptions(p))
	if e != nil {
		t.Fatal(e)
	}
	dest := url.URL{Scheme: "https", Host: fmt.Sprintf("same.fixture.invalid:%d", p.endpoint.Port), Path: "/dns-query"}
	tr := NewHTTPSRaw(boxDNS.NewTransportAdapter(C.DNSTypeHTTPS, "same-resolver", nil), lg, dialer.NewDetour(m, leaf.Tag(), false), &dest, http.Header{}, p.endpoint, cfg)
	defer tr.Reset()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r, e := tr.Exchange(ctx, ventoQADNSQuery())
	ventoQADNSRequire(t, r, e, "A")
	if p.requests.Load() != 1 || p.invalid.Load() != 0 {
		t.Fatal("ordinary request mismatch")
	}
	fmt.Println("VENTO_QA_DOH_ORDINARY_PASS")
}
