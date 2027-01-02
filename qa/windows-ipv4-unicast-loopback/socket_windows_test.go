//go:build windows && amd64

package socketstand

// Independent public loopback fixture; no product source, routes,
// firewall, drivers, external DNS, or external traffic.
import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const ipUnicastIf = 31

var loopback = netip.MustParseAddr("127.0.0.1")
var bestInterface = syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetBestInterface")

func routeIndex(t *testing.T) uint32 {
	t.Helper()
	var index uint32
	a := loopback.As4()
	// GetBestInterface accepts an IPv4 address in network byte order.
	code, _, _ := bestInterface.Call(uintptr(binary.LittleEndian.Uint32(a[:])), uintptr(unsafe.Pointer(&index)))
	if code != 0 || index == 0 {
		t.Fatalf("GetBestInterface: %d / %d", code, index)
	}
	iface, e := net.InterfaceByIndex(int(index))
	if e != nil || iface.Flags&net.FlagLoopback == 0 {
		t.Fatalf("not loopback: %v / %v", iface, e)
	}
	return index
}

func option(raw syscall.RawConn, set bool, index, want uint32) error {
	var result error
	e := raw.Control(func(fd uintptr) {
		h := syscall.Handle(fd)
		if set {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], index)
			if result = syscall.SetsockoptInt(h, syscall.IPPROTO_IP, ipUnicastIf, int(binary.LittleEndian.Uint32(b[:]))); result != nil {
				return
			}
		}
		got, err := syscall.GetsockoptInt(h, syscall.IPPROTO_IP, ipUnicastIf)
		if err != nil {
			result = err
			return
		}
		if uint32(got) != want {
			result = fmt.Errorf("readback %d != %d", got, want)
		}
	})
	return errors.Join(e, result)
}

func TestNativeIPv4PinnedTLS(t *testing.T) {
	index := routeIndex(t)
	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(204) }))
	defer server.Close()
	addr := server.Listener.Addr().(*net.TCPAddr).AddrPort()
	if addr.Addr() != loopback {
		t.Fatal("not loopback", addr)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	var pre, post atomic.Int32
	dial := func(c context.Context, network, requested string, selected, want uint32) (net.Conn, error) {
		if c.Err() != nil || network != "tcp" || requested != addr.String() {
			return nil, errors.New("fixture endpoint denied")
		}
		d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)), Control: func(network, address string, r syscall.RawConn) error {
			if network != "tcp4" || address != addr.String() {
				return errors.New("wrong socket endpoint")
			}
			if e := option(r, true, selected, want); e != nil {
				return e
			}
			pre.Add(1)
			return nil
		}}
		raw, e := d.DialContext(c, "tcp4", requested)
		if e != nil {
			return nil, e
		}
		conn, ok := raw.(*net.TCPConn)
		if !ok {
			raw.Close()
			return nil, errors.New("wrong transport")
		}
		rc, e := conn.SyscallConn()
		if e != nil || option(rc, false, selected, want) != nil || conn.LocalAddr().(*net.TCPAddr).AddrPort().Addr() != loopback || conn.RemoteAddr().(*net.TCPAddr).AddrPort() != addr {
			conn.Close()
			return nil, errors.New("exact socket mismatch")
		}
		post.Add(1)
		return conn, nil
	}
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DialContext: func(c context.Context, n, a string) (net.Conn, error) { return dial(c, n, a, index, index) }}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	response, e := client.Get(server.URL)
	if e != nil {
		t.Fatal(e)
	}
	_, e = io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if e != nil || response.StatusCode != 204 || hits.Load() != 1 || pre.Load() != 1 || post.Load() != 1 {
		t.Fatal("exact TLS result", e, response.StatusCode, hits.Load(), pre.Load(), post.Load())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if c, e := dial(ctx, "tcp", addr.String(), index, index+1); e == nil {
		c.Close()
		t.Fatal("mismatched readback accepted")
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if c, e := dial(canceled, "tcp", addr.String(), index, index); e == nil {
		c.Close()
		t.Fatal("canceled dial accepted")
	}
	if c, e := dial(ctx, "tcp", "127.0.0.1:1", index, index); e == nil {
		c.Close()
		t.Fatal("wrong endpoint accepted")
	}
	if hits.Load() != 1 || pre.Load() != 1 || post.Load() != 1 {
		t.Fatal("denied dial reached peer")
	}
	fmt.Printf("WINDOWS_PINNED_LOOPBACK_TLS_PASS index=%d tls204=1 readback_before=1 readback_after=1 denied=3\n", index)
}
