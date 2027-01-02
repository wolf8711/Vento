package libbox

// Independent TLS Trojan wire peer; no upstream implementation of the peer,
// provider requests or external sockets. QA compilation only.
import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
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

func qaTrojanCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7403), Subject: pkix.Name{CommonName: "Vento QA Trojan"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type qaTrojanPeer struct {
	listener                                               net.Listener
	accepts, handshakes, exactHeader, badHeader, failedTLS atomic.Int32
	wg                                                     sync.WaitGroup
	active                                                 sync.Map
}

func qaStartTrojanPeer(t *testing.T, target string, cert tls.Certificate, wantedPassword string) *qaTrojanPeer {
	t.Helper()
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	host, portText, e := net.SplitHostPort(target)
	if e != nil || host != "127.0.0.1" {
		t.Fatal("wrong fixture target", target, e)
	}
	port, e := strconv.Atoi(portText)
	if e != nil {
		t.Fatal(e)
	}
	hash := sha256.Sum224([]byte(wantedPassword))
	expected := hex.EncodeToString(hash[:])
	p := &qaTrojanPeer{listener: listener}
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
				_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
				c := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
				if e := c.Handshake(); e != nil {
					p.failedTLS.Add(1)
					return
				}
				p.handshakes.Add(1)
				// 56 ASCII SHA224 hex + CRLF + CONNECT + IPv4 + address + port + CRLF.
				var h [68]byte
				if _, e := io.ReadFull(c, h[:]); e != nil || string(h[:56]) != expected || string(h[56:58]) != "\r\n" || h[58] != 1 || h[59] != 1 || net.IP(h[60:64]).String() != "127.0.0.1" || binary.BigEndian.Uint16(h[64:66]) != uint16(port) || string(h[66:68]) != "\r\n" {
					p.badHeader.Add(1)
					return
				}
				p.exactHeader.Add(1)
				dst, e := net.DialTimeout("tcp4", target, 2*time.Second)
				if e != nil {
					return
				}
				defer dst.Close()
				_ = dst.SetDeadline(time.Now().Add(10 * time.Second))
				copied := make(chan struct{})
				go func() { _, _ = io.Copy(dst, c); _ = dst.Close(); close(copied) }()
				_, _ = io.Copy(c, dst)
				_ = raw.Close()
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
func (p *qaTrojanPeer) port() uint16 { return uint16(p.listener.Addr().(*net.TCPAddr).Port) }

func TestVentoQATrojanRealLoopbackScopedCommand(t *testing.T) {
	qaCommandSetup(t)
	var hits atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(204) }))
	defer origin.Close()
	trusted, other := qaTrojanCert(t), qaTrojanCert(t)
	for _, tc := range []struct {
		name     string
		peerCert tls.Certificate
		password string
		good     bool
	}{
		{"trusted", trusted, "vento-fixture-only-trojan", true},
		{"wrong-ca", other, "vento-fixture-only-trojan", false},
		{"wrong-password", trusted, "not-the-fixture-password", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := qaStartTrojanPeer(t, origin.Listener.Addr().String(), tc.peerCert, tc.password), qaStartTrojanPeer(t, origin.Listener.Addr().String(), trusted, "vento-fixture-only-trojan")
			var config string
			cmd, e := newCommandServerVentoQA(qaCommandHandler{}, nil, func(opts daemon.ServiceOptions) (*daemon.StartedService, error) {
				opts.Context = service.ContextWith[adapter.PlatformInterface](opts.Context, qaCommandRuntimePlatform{&platformInterfaceStub{}})
				var started *daemon.StartedService
				var e error
				started, config, e = daemon.NewVentoQATrojanCommandScopedService(opts, a.port(), b.port(), trusted.Certificate[0])
				return started, e
			})
			if e != nil {
				t.Fatal(e)
			}
			defer cmd.Close()
			bad, denied := newCommandServerVentoQA(qaCommandHandler{}, nil, func(opts daemon.ServiceOptions) (*daemon.StartedService, error) {
				opts.Context = service.ContextWith[adapter.PlatformInterface](opts.Context, qaCommandRuntimePlatform{&platformInterfaceStub{}})
				return daemon.NewVentoQACommandScopedService(opts, sha256.Sum256([]byte(config)), [][]adapter.VentoTestMember{{{Tag: "auto", Type: "selector"}, {Tag: "peer-a", Type: "trojan"}}})
			})
			if denied == nil {
				bad.Close()
				t.Fatal("ordinary constructor admitted Trojan fixture")
			}
			if e = cmd.StartOrReloadService(config, nil); e != nil {
				t.Fatal(e)
			}
			tr := origin.Client().Transport.(*http.Transport).Clone()
			tr.DialContext = cmd.dialContext
			tr.DisableKeepAlives = true
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
			before := hits.Load()
			get := func(allow bool) {
				t.Helper()
				resp, e := client.Get(origin.URL)
				if resp != nil {
					defer resp.Body.Close()
				}
				if allow {
					if e != nil {
						t.Fatal(e)
					}
					if resp.StatusCode != 204 {
						t.Fatal(resp.StatusCode)
					}
					if _, e = io.Copy(io.Discard, resp.Body); e != nil {
						t.Fatal(e)
					}
				} else if e == nil {
					t.Fatal("denied member reached origin")
				}
			}
			get(tc.good)
			if _, e = cmd.SelectOutbound(context.Background(), &daemon.SelectOutboundRequest{GroupTag: "auto", OutboundTag: "peer-b"}); e != nil {
				t.Fatal(e)
			}
			get(false)
			if _, e = cmd.SelectOutbound(context.Background(), &daemon.SelectOutboundRequest{GroupTag: "auto", OutboundTag: "peer-a"}); e != nil {
				t.Fatal(e)
			}
			get(tc.good)
			if e = cmd.CloseService(); e != nil {
				t.Fatal(e)
			}
			if e = cmd.StartOrReloadService(config, nil); e == nil {
				t.Fatal("retired owner accepted restart")
			}
			// Wait briefly for the two peer workers to record the final TLS rejection.
			deadline := time.Now().Add(time.Second)
			for a.exactHeader.Load()+a.badHeader.Load()+a.failedTLS.Load() < 2 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			var wantExact, wantBad, wantFailed, wantHits, wantHandshake int32
			switch tc.name {
			case "trusted":
				wantExact = 2
				wantHits = 2
				wantHandshake = 2
			case "wrong-ca":
				wantFailed = 2
			case "wrong-password":
				wantBad = 2
				wantHandshake = 2
			}
			if a.accepts.Load() != 2 || a.handshakes.Load() != wantHandshake || a.exactHeader.Load() != wantExact || a.badHeader.Load() != wantBad || a.failedTLS.Load() != wantFailed || b.accepts.Load() != 0 || hits.Load()-before != wantHits {
				t.Fatalf("wire %s a=%d tls=%d exact=%d bad=%d tlsFail=%d b=%d hits=%d", tc.name, a.accepts.Load(), a.handshakes.Load(), a.exactHeader.Load(), a.badHeader.Load(), a.failedTLS.Load(), b.accepts.Load(), hits.Load()-before)
			}
			fmt.Printf("VENTO_QA_TROJAN_REAL_LOOPBACK_PASS case=%s exact=%d tls204=%d wrong_password=%d wrong_ca=%d denied_member_sockets=0 ordinary_denied=1 retired=1\n", tc.name, wantExact, wantHits, wantBad, wantFailed)
		})
	}
}
