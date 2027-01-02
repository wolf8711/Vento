package libbox

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing/service"
)

type qaAutoSelectionPeer struct {
	ln                         net.Listener
	accepts, health, data, bad atomic.Int32
	active                     sync.Map
	wg                         sync.WaitGroup
}

func qaAutoSelectionStart(t *testing.T, health, data string, healthDelay time.Duration) *qaAutoSelectionPeer {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	parsePort := func(address string) uint16 {
		h, p, e := net.SplitHostPort(address)
		if e != nil || h != "127.0.0.1" {
			t.Fatal("not fixed loopback", address, e)
		}
		port, e := strconv.ParseUint(p, 10, 16)
		if e != nil || port == 0 {
			t.Fatal("bad fixture port", p, e)
		}
		return uint16(port)
	}
	hp, dp := parsePort(health), parsePort(data)
	if hp == dp {
		t.Fatal("fixture origins must be distinct")
	}
	id, _ := hex.DecodeString("d0ccef2907a14f4a9c95df2bbd6440c1")
	p := &qaAutoSelectionPeer{ln: listener}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			raw, e := listener.Accept()
			if e != nil {
				return
			}
			p.accepts.Add(1)
			p.active.Store(raw, true)
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				defer p.active.Delete(raw)
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(8 * time.Second))
				var h [26]byte
				if _, e := io.ReadFull(raw, h[:]); e != nil || h[0] != 0 || string(h[1:17]) != string(id) || h[17] != 0 || h[18] != 1 || h[21] != 1 || net.IP(h[22:26]).String() != "127.0.0.1" {
					p.bad.Add(1)
					return
				}
				destination := binary.BigEndian.Uint16(h[19:21])
				var target string
				switch destination {
				case hp:
					p.health.Add(1)
					target = health
					time.Sleep(healthDelay)
				case dp:
					p.data.Add(1)
					target = data
				default:
					p.bad.Add(1)
					return
				}
				dst, e := net.DialTimeout("tcp4", target, time.Second)
				if e != nil {
					return
				}
				defer dst.Close()
				_ = dst.SetDeadline(time.Now().Add(8 * time.Second))
				if _, e = raw.Write([]byte{0, 0}); e != nil {
					return
				}
				copyDone := make(chan struct{})
				go func() { _, _ = io.Copy(dst, raw); _ = dst.Close(); close(copyDone) }()
				_, _ = io.Copy(raw, dst)
				_ = raw.Close()
				<-copyDone
			}()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		p.active.Range(func(k, v any) bool { _ = k.(net.Conn).Close(); return true })
		p.wg.Wait()
	})
	return p
}
func (p *qaAutoSelectionPeer) port() uint16 { return uint16(p.ln.Addr().(*net.TCPAddr).Port) }
func (p *qaAutoSelectionPeer) idle() bool {
	empty := true
	p.active.Range(func(k, v any) bool { empty = false; return false })
	return empty
}

// Actual native URLTest must use health observations to select a granted
// physical peer, then select another granted peer on lost first listener.
// TLS payloads have exact nonce paths; no external forwarding or fake pings.
func TestVentoQAVLESSAutoSelectAndFailover(t *testing.T) {
	qaCommandSetup(t)
	var healthHits, first, second, other atomic.Int32
	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			other.Add(1)
			w.WriteHeader(404)
			return
		}
		healthHits.Add(1)
		w.WriteHeader(204)
	}))
	defer health.Close()
	data := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/first-7f4fd6a1":
			first.Add(1)
			fmt.Fprint(w, "first-7f4fd6a1")
		case "/second-cd91ea03":
			second.Add(1)
			fmt.Fprint(w, "second-cd91ea03")
		default:
			other.Add(1)
			w.WriteHeader(404)
		}
	}))
	defer data.Close()
	a := qaAutoSelectionStart(t, health.Listener.Addr().String(), data.Listener.Addr().String(), 0)
	b := qaAutoSelectionStart(t, health.Listener.Addr().String(), data.Listener.Addr().String(), 200*time.Millisecond)
	c := qaAutoSelectionStart(t, health.Listener.Addr().String(), data.Listener.Addr().String(), 0)
	var config string
	cmd, err := newCommandServerVentoQA(qaCommandHandler{}, nil, func(opts daemon.ServiceOptions) (*daemon.StartedService, error) {
		opts.Context = service.ContextWith[adapter.PlatformInterface](opts.Context, qaCommandRuntimePlatform{&platformInterfaceStub{}})
		var s *daemon.StartedService
		var e error
		s, config, e = daemon.NewVentoQAVLESSAutoCommandScopedService(opts, b.port(), a.port(), c.port(), uint16(health.Listener.Addr().(*net.TCPAddr).Port))
		return s, e
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cmd.Close()
	if err = cmd.StartOrReloadService(config, nil); err != nil {
		t.Fatal(err)
	}
	wait := func(label string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(6 * time.Second)
		for !cond() && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		if !cond() {
			t.Fatalf("%s timeout health A=%d B=%d C=%d", label, a.health.Load(), b.health.Load(), c.accepts.Load())
		}
	}
	// The slow peer B is first in provider order; A winning proves real history.
	wait("startup health", func() bool { return healthHits.Load() == 2 && a.idle() && b.idle() })
	time.Sleep(100 * time.Millisecond)
	transport := data.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = cmd.dialContext
	transport.DisableKeepAlives = true
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	get := func(path string) {
		t.Helper()
		r, e := client.Get(data.URL + "/" + path)
		if e != nil {
			t.Fatal(e)
		}
		defer r.Body.Close()
		got, e := io.ReadAll(r.Body)
		if e != nil || r.StatusCode != 200 || string(got) != path {
			t.Fatalf("bad TLS payload: %d %q %v", r.StatusCode, got, e)
		}
	}
	get("first-7f4fd6a1")
	if a.data.Load() != 1 || b.data.Load() != 0 || c.accepts.Load() != 0 || first.Load() != 1 {
		t.Fatalf("fastest did not select A: data A=%d B=%d C=%d", a.data.Load(), b.data.Load(), c.accepts.Load())
	}
	wait("first TLS socket closed", a.idle)
	if e := a.ln.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e := cmd.URLTest(context.Background(), &daemon.URLTestRequest{OutboundTag: "auto"}); e != nil {
		t.Fatal(e)
	}
	wait("B reprobed", func() bool { return b.health.Load() == 2 && b.idle() && healthHits.Load() == 3 })
	// Health results from B are written after its HTTP response and close.
	time.Sleep(100 * time.Millisecond)
	get("second-cd91ea03")
	if err = cmd.CloseService(); err != nil {
		t.Fatal(err)
	}
	if a.data.Load() != 1 || b.data.Load() != 1 || c.accepts.Load() != 0 || first.Load() != 1 || second.Load() != 1 || other.Load() != 0 || a.bad.Load() != 0 || b.bad.Load() != 0 {
		t.Fatalf("wrong failover evidence first=%d second=%d A=%d B=%d C=%d other=%d", first.Load(), second.Load(), a.data.Load(), b.data.Load(), c.accepts.Load(), other.Load())
	}
	fmt.Println("VENTO_QA_AUTO_REAL_SELECTION_PASS startup_health=2 failover_health=1 tls_A=1 tls_B=1 denied_accepts=0")
}
