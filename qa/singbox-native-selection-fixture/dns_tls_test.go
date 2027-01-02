package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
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

type ventoQADoTPeer struct {
	endpoint                                 M.Socksaddr
	roots, label, mode, alpn                 string
	listener                                 net.Listener
	cfg                                      *stdtls.Config
	opened, closed, queries, invalid, hellos atomic.Int32
	probeA, probeAAAA                        atomic.Int32
	seen                                     chan struct{}
	wg                                       sync.WaitGroup
}

func newVentoQADoTPeer(t *testing.T, label, mode, alpn string) *ventoQADoTPeer {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	crt := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"same.fixture.invalid"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, crt, crt, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	p := &ventoQADoTPeer{endpoint: M.ParseSocksaddr(ln.Addr().String()), roots: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), label: label, mode: mode, alpn: alpn, listener: ln, seen: make(chan struct{}, 8), cfg: &stdtls.Config{Certificates: []stdtls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}}
	if alpn != "" {
		p.cfg.NextProtos = []string{alpn}
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			raw, e := ln.Accept()
			if e != nil {
				return
			}
			p.opened.Add(1)
			p.wg.Add(1)
			go p.serve(raw)
		}
	}()
	t.Cleanup(func() { ln.Close(); p.wg.Wait() })
	return p
}
func (p *ventoQADoTPeer) serve(raw net.Conn) {
	defer p.wg.Done()
	defer p.closed.Add(1)
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(4 * time.Second))
	if p.mode == "held-handshake" {
		var b [1]byte
		if _, e := io.ReadFull(raw, b[:]); e != nil {
			return
		}
		if b[0] == 22 {
			p.hellos.Add(1)
		}
		p.seen <- struct{}{}
		_, _ = io.Copy(io.Discard, raw)
		return
	}
	c := stdtls.Server(raw, p.cfg.Clone())
	if c.Handshake() != nil {
		return
	}
	if c.ConnectionState().NegotiatedProtocol != p.alpn {
		p.invalid.Add(1)
		return
	}
	var b [2]byte
	if _, e := io.ReadFull(c, b[:]); e != nil {
		return
	}
	wire := make([]byte, int(binary.BigEndian.Uint16(b[:])))
	if _, e := io.ReadFull(c, wire); e != nil {
		return
	}
	q := new(mDNS.Msg)
	if q.Unpack(wire) != nil || (p.mode != "ordinary" && q.Id != 500) || q.Response || len(q.Question) != 1 || q.Question[0].Name != "same.fixture.invalid." || q.Question[0].Qclass != mDNS.ClassINET {
		p.invalid.Add(1)
		return
	}
	// The pinned ordinary query multiplexer deliberately opens a second
	// socket for A/AAAA connection-reuse probes. Scoped transport must
	// never use this path. Verify both probes on the same socket, in order.
	if p.mode == "ordinary" && q.Question[0].Qtype == mDNS.TypeA && q.Id == 1 {
		p.probeA.Add(1)
		first := q
		if _, e := io.ReadFull(c, b[:]); e != nil {
			p.invalid.Add(1)
			return
		}
		wire := make([]byte, int(binary.BigEndian.Uint16(b[:])))
		if _, e := io.ReadFull(c, wire); e != nil {
			p.invalid.Add(1)
			return
		}
		second := new(mDNS.Msg)
		if second.Unpack(wire) != nil || second.Response || second.Id != 2 || len(second.Question) != 1 || second.Question[0].Name != first.Question[0].Name || second.Question[0].Qclass != mDNS.ClassINET || second.Question[0].Qtype != mDNS.TypeAAAA {
			p.invalid.Add(1)
			return
		}
		p.probeAAAA.Add(1)
		for _, request := range []*mDNS.Msg{second, first} {
			r := new(mDNS.Msg)
			r.SetReply(request)
			wire, e := r.Pack()
			if e != nil {
				p.invalid.Add(1)
				return
			}
			binary.BigEndian.PutUint16(b[:], uint16(len(wire)))
			if _, e = c.Write(append(b[:], wire...)); e != nil {
				p.invalid.Add(1)
				return
			}
		}
		return
	}
	if q.Question[0].Qtype != mDNS.TypeTXT {
		p.invalid.Add(1)
		return
	}
	p.queries.Add(1)
	p.seen <- struct{}{}
	if p.mode == "held-response" {
		_, _ = io.Copy(io.Discard, c)
		return
	}
	r := new(mDNS.Msg)
	r.SetReply(q)
	r.Answer = []mDNS.RR{&mDNS.TXT{Hdr: mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeTXT, Class: mDNS.ClassINET, Ttl: 1}, Txt: []string{p.label}}}
	switch p.mode {
	case "wrong-id":
		r.Id++
	case "wrong-question":
		r.Question[0].Name = "other.invalid."
	case "wrong-qr":
		r.Response = false
	case "truncated":
		r.Truncated = true
	case "malformed":
		_, _ = c.Write([]byte{0, 3, 1, 2, 3})
		return
	}
	r.Compress = true
	wire, e := r.Pack()
	if e != nil {
		return
	}
	binary.BigEndian.PutUint16(b[:], uint16(len(wire)))
	_, _ = c.Write(append(b[:], wire...))
}
func ventoQADoTOptions(p *ventoQADoTPeer) option.OutboundTLSOptions {
	off := false
	op := option.OutboundTLSOptions{Enabled: true, ServerName: "same.fixture.invalid", Certificate: []string{p.roots}, RecordFragment: &off}
	if p.alpn != "" {
		op.ALPN = []string{p.alpn}
	}
	return op
}
func ventoQADoTMake(t *testing.T, p *ventoQADoTPeer, op option.OutboundTLSOptions) (*TLSTransport, *adapter.VentoTestScope, *ventoQADNSLeaf, *ventoQADNSManager) {
	t.Helper()
	leaf := &ventoQADNSLeaf{endpoint: p.endpoint}
	m := &ventoQADNSManager{leaf: leaf, fallback: leaf}
	s := adapter.NewVentoTestScope([]adapter.VentoTestMember{{Tag: leaf.Tag(), Type: leaf.Type()}})
	t.Cleanup(s.Retire)
	tr, e := VentoQANewTLS(context.Background(), boxDNS.NewTransportAdapter(C.DNSTypeTLS, "same-resolver", nil), log.NewNOPFactory().NewLogger("qa"), dialer.NewDetour(m, leaf.Tag(), false), p.endpoint, op)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(tr.Reset)
	if e = tr.VentoQABindScope(s, leaf); e != nil {
		t.Fatal(e)
	}
	return tr, s, leaf, m
}
func TestVentoQAScopedDoTIsolation(t *testing.T) {
	for _, alpn := range []string{"", "dot"} {
		t.Run(fmt.Sprintf("alpn=%q", alpn), func(t *testing.T) {
			a, b := newVentoQADoTPeer(t, "A", "normal", alpn), newVentoQADoTPeer(t, "B", "normal", alpn)
			ta, sa, la, ma := ventoQADoTMake(t, a, ventoQADoTOptions(a))
			tb, sb, lb, mb := ventoQADoTMake(t, b, ventoQADoTOptions(b))
			ra, rb := ventoQARouter(t, sa.Context(context.Background())), ventoQARouter(t, sb.Context(context.Background()))
			oa, ob := adapter.DNSQueryOptions{Transport: ta}, adapter.DNSQueryOptions{Transport: tb}
			r, e := ra.Exchange(context.Background(), ventoQADNSQuery(), oa)
			ventoQADNSRequire(t, r, e, "A")
			out := ventoQADNSJoin(t, ventoQARouterAsync(rb, context.Background(), ventoQADNSQuery(), ob))
			ventoQADNSRequire(t, out.r, out.err, "B")
			r, e = ra.Exchange(context.Background(), ventoQADNSQuery(), ob)
			ventoQADNSDeny(t, r, e)
			r, e = ra.Exchange(context.Background(), ventoQADNSQuery(), oa)
			ventoQADNSRequire(t, r, e, "A")
			ventoQAWait(t, "exact TLS closure", func() bool { return a.closed.Load() == 2 && b.closed.Load() == 1 })
			if a.queries.Load() != 2 || b.queries.Load() != 1 || a.invalid.Load()+b.invalid.Load() != 0 || la.calls.Load() != 2 || lb.calls.Load() != 1 || ma.defaults.Load()+mb.defaults.Load() != 0 {
				t.Fatal("source mismatch")
			}
			fmt.Printf("VENTO_QA_DOT_ISOLATION_PASS alpn=%q exact_queries=3 closed=3 default=0\n", alpn)
		})
	}
}
func TestVentoQAScopedDoTWrongResponse(t *testing.T) {
	for _, mode := range []string{"wrong-id", "wrong-question", "wrong-qr", "truncated", "malformed", "wrong-cert", "wrong-alpn"} {
		t.Run(mode, func(t *testing.T) {
			alpn := "dot"
			if mode == "wrong-alpn" {
				alpn = ""
			}
			p := newVentoQADoTPeer(t, "A", mode, alpn)
			op := ventoQADoTOptions(p)
			if mode == "wrong-cert" {
				other := newVentoQADoTPeer(t, "B", "normal", "dot")
				op.Certificate = []string{other.roots}
			}
			if mode == "wrong-alpn" {
				op.ALPN = []string{"dot"}
			}
			tr, s, l, m := ventoQADoTMake(t, p, op)
			r, e := tr.Exchange(s.Context(context.Background()), ventoQADNSQuery())
			if e == nil || r != nil {
				t.Fatal("invalid TLS or DNS accepted")
			}
			ventoQAWait(t, "TLS closure", func() bool { return p.closed.Load() == 1 })
			want := int32(1)
			if mode == "wrong-cert" || mode == "wrong-alpn" {
				want = 0
			}
			if p.queries.Load() != want || l.calls.Load() != 1 || m.defaults.Load() != 0 || p.opened.Load() != 1 {
				t.Fatal("unexpected fallback")
			}
			fmt.Println("VENTO_QA_DOT_WRONG_PASS mode=" + mode)
		})
	}
}
func TestVentoQAScopedDoTDenied(t *testing.T) {
	p := newVentoQADoTPeer(t, "A", "normal", "dot")
	tr, s, l, m := ventoQADoTMake(t, p, ventoQADoTOptions(p))
	r, e := tr.Exchange(context.Background(), ventoQADNSQuery())
	ventoQADNSDeny(t, r, e)
	fresh := adapter.NewVentoTestScope([]adapter.VentoTestMember{{Tag: l.Tag(), Type: l.Type()}})
	defer fresh.Retire()
	r, e = tr.Exchange(fresh.Context(context.Background()), ventoQADNSQuery())
	ventoQADNSDeny(t, r, e)
	lg := log.NewNOPFactory().NewLogger("qa")
	base := dialer.NewDetour(m, l.Tag(), false)
	for _, mode := range []string{"insecure", "ech", "fragment", "alpn", "default-record"} {
		op := ventoQADoTOptions(p)
		switch mode {
		case "insecure":
			op.Insecure = true
		case "ech":
			op.ECH = &option.OutboundECHOptions{Enabled: true}
		case "fragment":
			op.Fragment = true
		case "alpn":
			op.ALPN = []string{"h2"}
		case "default-record":
			op.RecordFragment = nil
		}
		if _, e := VentoQANewTLS(context.Background(), boxDNS.NewTransportAdapter(C.DNSTypeTLS, "same-resolver", nil), lg, base, p.endpoint, op); e == nil {
			t.Fatal("unsupported option accepted")
		}
	}
	cfg, e := boxTLS.NewSTDClient(context.Background(), lg, "same.fixture.invalid", ventoQADoTOptions(p))
	if e != nil {
		t.Fatal(e)
	}
	raw := NewTLSRaw(lg, boxDNS.NewTransportAdapter(C.DNSTypeTLS, "same-resolver", nil), base, p.endpoint, cfg)
	defer raw.Reset()
	if e = raw.VentoQABindScope(fresh, l); e == nil {
		t.Fatal("raw wrapper admitted")
	}
	r, e = raw.Exchange(fresh.Context(context.Background()), ventoQADNSQuery())
	ventoQADNSDeny(t, r, e)
	s.Retire()
	r, e = tr.Exchange(s.Context(context.Background()), ventoQADNSQuery())
	ventoQADNSDeny(t, r, e)
	if p.opened.Load() != 0 || l.calls.Load() != 0 || m.defaults.Load() != 0 {
		t.Fatal("denied network attempted")
	}
	fmt.Println("VENTO_QA_DOT_DENIED_PASS no_socket=1")
}
func TestVentoQAScopedDoTRetirement(t *testing.T) {
	for _, stage := range []string{"dial", "handshake", "response"} {
		for _, mode := range []string{"caller", "owner", "scope"} {
			t.Run(stage+"-"+mode, func(t *testing.T) {
				peerMode := "normal"
				if stage == "handshake" {
					peerMode = "held-handshake"
				}
				if stage == "response" {
					peerMode = "held-response"
				}
				p := newVentoQADoTPeer(t, "A", peerMode, "dot")
				tr, s, l, m := ventoQADoTMake(t, p, ventoQADoTOptions(p))
				owner, stop := context.WithCancel(s.Context(context.Background()))
				defer stop()
				caller, cancel := context.WithCancel(context.Background())
				defer cancel()
				router := ventoQARouter(t, owner)
				var once sync.Once
				release := func() {
					if stage == "dial" {
						once.Do(func() { close(l.release) })
					}
				}
				defer release()
				entered := (<-chan struct{})(p.seen)
				if stage == "dial" {
					l.late = true
					l.entered = make(chan struct{})
					l.release = make(chan struct{})
					entered = l.entered
				}
				opt := adapter.DNSQueryOptions{Transport: tr}
				ch := ventoQARouterAsync(router, caller, ventoQADNSQuery(), opt)
				select {
				case <-entered:
				case <-time.After(2 * time.Second):
					t.Fatal("DoT phase did not enter")
				}
				r, e := router.Exchange(context.Background(), ventoQADNSQuery(), opt)
				ventoQADNSDeny(t, r, e)
				switch mode {
				case "caller":
					cancel()
				case "owner":
					stop()
				case "scope":
					s.Retire()
				}
				release()
				out := ventoQADNSJoin(t, ch)
				ventoQADNSDeny(t, out.r, out.err)
				ventoQAWait(t, "exact TLS close", func() bool { return p.closed.Load() == 1 && p.opened.Load() == 1 })
				want := int32(0)
				if stage == "response" {
					want = 1
				}
				if p.queries.Load() != want || p.invalid.Load() != 0 || l.calls.Load() != 1 || m.defaults.Load() != 0 || stage == "handshake" && p.hellos.Load() != 1 {
					t.Fatal("retired TLS sent request or retry")
				}
				fmt.Printf("VENTO_QA_DOT_RETIRED_PASS stage=%s mode=%s queries=%d closed=1 default=0\n", stage, mode, want)
			})
		}
	}
}
func TestVentoQAOrdinaryDoTBaseline(t *testing.T) {
	p := newVentoQADoTPeer(t, "A", "ordinary", "")
	leaf := &ventoQADNSLeaf{endpoint: p.endpoint}
	m := &ventoQADNSManager{leaf: leaf, fallback: leaf}
	lg := log.NewNOPFactory().NewLogger("qa")
	cfg, e := boxTLS.NewSTDClient(context.Background(), lg, "same.fixture.invalid", ventoQADoTOptions(p))
	if e != nil {
		t.Fatal(e)
	}
	tr := NewTLSRaw(lg, boxDNS.NewTransportAdapter(C.DNSTypeTLS, "same-resolver", nil), dialer.NewDetour(m, leaf.Tag(), false), p.endpoint, cfg)
	defer tr.Reset()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r, e := tr.Exchange(ctx, ventoQADNSQuery())
	ventoQADNSRequire(t, r, e, "A")
	ventoQAWait(t, "ordinary reuse probe and query both closed", func() bool { return p.closed.Load() == 2 })
	if p.queries.Load() != 1 || p.probeA.Load() != 1 || p.probeAAAA.Load() != 1 || p.invalid.Load() != 0 || p.opened.Load() != 2 || leaf.calls.Load() != 2 || m.defaults.Load() != 0 {
		t.Fatalf("ordinary DoT mismatch queries=%d probeA=%d probeAAAA=%d invalid=%d opened=%d closed=%d leaf_dials=%d defaults=%d", p.queries.Load(), p.probeA.Load(), p.probeAAAA.Load(), p.invalid.Load(), p.opened.Load(), p.closed.Load(), leaf.calls.Load(), m.defaults.Load())
	}
	fmt.Println("VENTO_QA_DOT_ORDINARY_PASS query=1 probe_A=1 probe_AAAA=1 sockets=2 defaults=0")
}
