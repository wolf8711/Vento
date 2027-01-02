package libbox

// Real TCP VLESS protocol witness with a deliberately independent small
// loopback peer. No external servers, no user subscriptions. This test is
// Linux/mobile-boundary QA only (no Android TUN or production capability).
import (
	"context"
	"crypto/sha256"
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

type qaVLESSPeer struct {
	listener                        net.Listener
	accepts, exactHeader, badHeader atomic.Int32
	wg                              sync.WaitGroup
	active                          sync.Map
}

func qaStartVLESSPeer(t *testing.T, target string) *qaVLESSPeer {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &qaVLESSPeer{listener: listener}
	targetHost, targetPort, err := net.SplitHostPort(target)
	if err != nil || targetHost != "127.0.0.1" {
		t.Fatal("wrong fixture target", target, err)
	}
	port, err := strconv.Atoi(targetPort)
	if err != nil {
		t.Fatal(err)
	}
	id, err := hex.DecodeString("d0ccef2907a14f4a9c95df2bbd6440c1")
	if err != nil {
		t.Fatal(err)
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			p.accepts.Add(1)
			p.active.Store(c, true)
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				defer p.active.Delete(c)
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(20 * time.Second))
				// VLESS v0, UUID, zero addons, TCP, literal IPv4, exact origin.
				var h [26]byte
				if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 0 || string(h[1:17]) != string(id) || h[17] != 0 || h[18] != 1 || binary.BigEndian.Uint16(h[19:21]) != uint16(port) || h[21] != 1 || net.IP(h[22:26]).String() != "127.0.0.1" {
					p.badHeader.Add(1)
					return
				}
				p.exactHeader.Add(1)
				dst, err := net.DialTimeout("tcp4", target, 2*time.Second)
				if err != nil {
					return
				}
				defer dst.Close()
				_ = dst.SetDeadline(time.Now().Add(20 * time.Second))
				if _, err := c.Write([]byte{0, 0}); err != nil {
					return
				}
				copied := make(chan struct{})
				go func() { _, _ = io.Copy(dst, c); _ = dst.Close(); close(copied) }()
				_, _ = io.Copy(c, dst)
				_ = c.Close()
				<-copied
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
func (p *qaVLESSPeer) port() uint16 { return uint16(p.listener.Addr().(*net.TCPAddr).Port) }

func TestVentoQAVLESSRealLoopbackScopedCommand(t *testing.T) {
	qaCommandSetup(t)
	var hits atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(204) }))
	defer origin.Close()
	a, b := qaStartVLESSPeer(t, origin.Listener.Addr().String()), qaStartVLESSPeer(t, origin.Listener.Addr().String())
	var config string
	cmd, err := newCommandServerVentoQA(qaCommandHandler{}, nil, func(opts daemon.ServiceOptions) (*daemon.StartedService, error) {
		opts.Context = service.ContextWith[adapter.PlatformInterface](opts.Context, qaCommandRuntimePlatform{&platformInterfaceStub{}})
		var started *daemon.StartedService
		var e error
		started, config, e = daemon.NewVentoQAVLESSCommandScopedService(opts, a.port(), b.port())
		return started, e
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cmd.Close()
	// The unchanged ordinary/JNI bridge must still reject this type.
	bad, denied := newCommandServerVentoQA(qaCommandHandler{}, nil, func(opts daemon.ServiceOptions) (*daemon.StartedService, error) {
		opts.Context = service.ContextWith[adapter.PlatformInterface](opts.Context, qaCommandRuntimePlatform{&platformInterfaceStub{}})
		return daemon.NewVentoQACommandScopedService(opts, sha256.Sum256([]byte(config)), [][]adapter.VentoTestMember{{{Tag: "auto", Type: "selector"}, {Tag: "peer-a", Type: "vless"}}})
	})
	if denied == nil {
		bad.Close()
		t.Fatal("ordinary JNI bridge admitted VLESS fixture type")
	}
	if err := cmd.StartOrReloadService(config, nil); err != nil {
		t.Fatal(err)
	}
	transport := origin.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = cmd.dialContext
	transport.DisableKeepAlives = true
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	get := func(allow bool) {
		t.Helper()
		resp, err := client.Get(origin.URL)
		if allow {
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			_, err = io.Copy(io.Discard, resp.Body)
			if err != nil || resp.StatusCode != 204 {
				t.Fatalf("unexpected result %v %d", err, resp.StatusCode)
			}
		} else {
			if resp != nil {
				resp.Body.Close()
			}
			if err == nil {
				t.Fatal("denied member reached TLS origin")
			}
		}
	}
	get(true)
	if _, err := cmd.SelectOutbound(context.Background(), &daemon.SelectOutboundRequest{GroupTag: "auto", OutboundTag: "peer-b"}); err != nil {
		t.Fatal(err)
	}
	get(false)
	if _, err := cmd.SelectOutbound(context.Background(), &daemon.SelectOutboundRequest{GroupTag: "auto", OutboundTag: "peer-a"}); err != nil {
		t.Fatal(err)
	}
	get(true)
	if err := cmd.CloseService(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.StartOrReloadService(config, nil); err == nil {
		t.Fatal("retired owner accepted restart")
	}
	if a.accepts.Load() != 2 || a.exactHeader.Load() != 2 || a.badHeader.Load() != 0 || b.accepts.Load() != 0 || hits.Load() != 2 {
		t.Fatalf("wrong wire evidence a=%d exact=%d bad=%d b=%d hits=%d", a.accepts.Load(), a.exactHeader.Load(), a.badHeader.Load(), b.accepts.Load(), hits.Load())
	}
	fmt.Println("VENTO_QA_VLESS_REAL_LOOPBACK_PASS exact_vless_headers=2 exact_tls204=2 denied_member_sockets=0 ordinary_denied=1 retired=1")
}
