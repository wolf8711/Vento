package route

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sync/semaphore"
)

// Actual route.HijackDNSPacket, with a deliberately held callback from an
// injected DNSRouter and a real independent UDP packet receiver. No production
// DNS, native TUN, or remote network is involved in this scheduler regression.
type ventoQAHijackPending struct {
	q  *mDNS.Msg
	cb func(*mDNS.Msg, error)
}
type ventoQAHijackAsync struct {
	adapter.DNSRouter
	pending chan ventoQAHijackPending
	count   atomic.Int32
}

func (d *ventoQAHijackAsync) ExchangeAsync(_ context.Context, q *mDNS.Msg, _ adapter.DNSQueryOptions, cb func(*mDNS.Msg, error)) {
	d.count.Add(1)
	d.pending <- ventoQAHijackPending{q: q.Copy(), cb: cb}
}

type ventoQAHijackWriter struct {
	socket  net.PacketConn
	entered chan M.Socksaddr
	hold    <-chan struct{}
	count   atomic.Int32
}

func (w *ventoQAHijackWriter) WritePacket(b *buf.Buffer, d M.Socksaddr) error {
	defer b.Release()
	w.count.Add(1)
	w.entered <- d
	if w.hold != nil {
		<-w.hold
	}
	dest, e := net.ResolveUDPAddr("udp4", d.String())
	if e != nil {
		return e
	}
	_, e = w.socket.WriteTo(b.Bytes(), dest)
	return e
}
func ventoQAHijackWait(t *testing.T, d *ventoQAHijackAsync) ventoQAHijackPending {
	t.Helper()
	select {
	case p := <-d.pending:
		return p
	case <-time.After(time.Second):
		t.Fatal("missing async DNS request")
		return ventoQAHijackPending{}
	}
}
func ventoQAHijackQuery(t *testing.T, id uint16) []byte {
	t.Helper()
	q := new(mDNS.Msg)
	q.SetQuestion("hijack.fixture.invalid.", mDNS.TypeTXT)
	q.Id = id
	b, e := q.Pack()
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func ventoQAHijackAnswer(q *mDNS.Msg) *mDNS.Msg {
	r := new(mDNS.Msg)
	r.SetReply(q)
	r.Answer = []mDNS.RR{&mDNS.TXT{Hdr: mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeTXT, Class: mDNS.ClassINET, Ttl: 1}, Txt: []string{"exact-hijack"}}}
	return r
}
func ventoQAHijackAssertHeld(t *testing.T, r *Router, stage string) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Millisecond)
	for time.Now().Before(deadline) {
		if r.dnsHijackSem.TryAcquire(1) {
			r.dnsHijackSem.Release(1)
			t.Fatalf("QA_HIJACK_EARLY_CAPACITY_RELEASE stage=%s", stage)
		}
		time.Sleep(time.Millisecond)
	}
}
func ventoQAHijackWaitFree(t *testing.T, r *Router) {
	t.Helper()
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) {
		if r.dnsHijackSem.TryAcquire(1) {
			r.dnsHijackSem.Release(1)
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("DNS callback failed to release capacity")
}
func TestVentoQAOrdinaryHijackCallbackCapacity(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &ventoQAHijackAsync{pending: make(chan ventoQAHijackPending, 4)}
	r := &Router{ctx: ctx, logger: log.NewNOPFactory().NewLogger("qa"), dns: d, dnsHijackSem: semaphore.NewWeighted(1)}
	source, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer source.Close()
	dest, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer dest.Close()
	release := make(chan struct{})
	w := &ventoQAHijackWriter{socket: source, entered: make(chan M.Socksaddr, 2), hold: release}
	meta := adapter.InboundContext{Destination: M.ParseSocksaddr(dest.LocalAddr().String())}
	r.HijackDNSPacket(ctx, ventoQAHijackQuery(t, 500), w, meta)
	p := ventoQAHijackWait(t, d)
	ventoQAHijackAssertHeld(t, r, "callback")
	r.HijackDNSPacket(ctx, ventoQAHijackQuery(t, 501), w, meta)
	if d.count.Load() != 1 {
		t.Fatal("over-limit callback dispatched")
	}
	done := make(chan struct{})
	go func() { p.cb(ventoQAHijackAnswer(p.q), nil); close(done) }()
	select {
	case actual := <-w.entered:
		if actual != meta.Destination {
			t.Fatal("wrong response destination")
		}
	case <-time.After(time.Second):
		t.Fatal("writer didn't start")
	}
	ventoQAHijackAssertHeld(t, r, "writer")
	r.HijackDNSPacket(ctx, ventoQAHijackQuery(t, 502), w, meta)
	if d.count.Load() != 1 {
		t.Fatal("over-limit writer dispatched")
	}
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("writer did not join")
	}
	_ = dest.SetReadDeadline(time.Now().Add(time.Second))
	wire := make([]byte, 4096)
	n, from, e := dest.ReadFrom(wire)
	if e != nil {
		t.Fatal(e)
	}
	msg := new(mDNS.Msg)
	if from.String() != source.LocalAddr().String() || msg.Unpack(wire[:n]) != nil || msg.Id != 500 || !msg.Response || len(msg.Answer) != 1 || msg.Answer[0].(*mDNS.TXT).Txt[0] != "exact-hijack" {
		t.Fatal("wrong UDP response")
	}
	ventoQAHijackWaitFree(t, r)
	// A duplicate callback cannot release twice or send a second packet.
	p.cb(ventoQAHijackAnswer(p.q), nil)
	if w.count.Load() != 1 {
		t.Fatal("duplicate response write")
	}
	r.HijackDNSPacket(ctx, ventoQAHijackQuery(t, 503), w, meta)
	p2 := ventoQAHijackWait(t, d)
	p2.cb(nil, errors.New("fixture DNS failure"))
	ventoQAHijackWaitFree(t, r)
	if d.count.Load() != 2 || w.count.Load() != 1 {
		t.Fatal("callback count mismatch")
	}
	fmt.Println("VENTO_QA_HIJACK_CAPACITY_PASS callbacks=2 writes=1 dropped=2 duplicate=0 UDP=1")
}
func TestVentoQAOrdinaryHijackCancelledCallback(t *testing.T) {
	for _, mode := range []string{"caller", "owner"} {
		t.Run(mode, func(t *testing.T) {
			owner, stopOwner := context.WithCancel(context.Background())
			defer stopOwner()
			caller, stopCaller := context.WithCancel(context.Background())
			defer stopCaller()
			d := &ventoQAHijackAsync{pending: make(chan ventoQAHijackPending, 1)}
			r := &Router{ctx: owner, logger: log.NewNOPFactory().NewLogger("qa"), dns: d, dnsHijackSem: semaphore.NewWeighted(1)}
			source, e := net.ListenPacket("udp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer source.Close()
			dest, e := net.ListenPacket("udp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer dest.Close()
			w := &ventoQAHijackWriter{socket: source, entered: make(chan M.Socksaddr, 2)}
			r.HijackDNSPacket(caller, ventoQAHijackQuery(t, 500), w, adapter.InboundContext{Destination: M.ParseSocksaddr(dest.LocalAddr().String())})
			p := ventoQAHijackWait(t, d)
			if mode == "owner" {
				stopOwner()
			} else {
				stopCaller()
			}
			p.cb(ventoQAHijackAnswer(p.q), nil)
			ventoQAHijackWaitFree(t, r)
			_ = dest.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
			wire := make([]byte, 128)
			if _, _, e = dest.ReadFrom(wire); e == nil || w.count.Load() != 0 || d.count.Load() != 1 {
				t.Fatal("retired response wrote UDP")
			}
			fmt.Printf("VENTO_QA_HIJACK_CANCEL_PASS mode=%s writes=0 capacity=1\n", mode)
		})
	}
}
