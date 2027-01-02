//go:build windows

package main

// Disposable Windows Server fixture. Two Wintun peers, a single reserved
// benchmark /32, an independently authenticated DoH endpoint, and an exact
// IPv4 interface/socket witness. No default route, DNS, physical adapter,
// firewall configuration, or real provider is modified.
import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

var (
	destPrefix    = netip.PrefixFrom(target.Addr(), 32)
	nextHop       = netip.IPv4Unspecified()
	bestRouteProc = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetBestRoute2")
)

const ipUnicastIf = 31

type adapterPeer struct {
	name                                                   string
	local                                                  netip.Addr
	metric                                                 uint32
	luid                                                   winipcfg.LUID
	index                                                  uint32
	guid                                                   windows.GUID
	adapter                                                *wintun.Adapter
	session                                                wintun.Session
	sessionOpen, addrAdded, routeAdded                     bool
	device                                                 tun.Device
	peer                                                   *dohPeer
	stopIn, doneIn, doneOut                                chan struct{}
	closing                                                atomic.Bool
	inPackets, outPackets, syns, wrongSource, bridgeErrors atomic.Int32
}

func (a *adapterPeer) init(cert tls.Certificate, label byte, completeID, heldID uint16) (err error) {
	a.adapter, err = wintun.CreateAdapter(a.name, "VentoDoHQA", nil)
	if err != nil {
		return err
	}
	a.luid = winipcfg.LUID(a.adapter.LUID())
	if a.luid == 0 {
		return errors.New("empty adapter LUID")
	}
	a.session, err = a.adapter.StartSession(0x400000)
	if err != nil {
		return err
	}
	a.sessionOpen = true
	if err = a.luid.AddIPAddress(netip.PrefixFrom(a.local, 32)); err != nil {
		return err
	}
	a.addrAdded = true
	// Wait for the actual Windows address and interface, not a local flag.
	for deadline := time.Now().Add(8 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		address, ae := a.luid.IPAddress(a.local)
		iface, ie := a.luid.Interface()
		if ae == nil && ie == nil && address.DadState == winipcfg.DadStatePreferred && address.InterfaceLUID == a.luid && address.Address.Addr() == a.local && !address.SkipAsSource && address.OnLinkPrefixLength == 32 && iface.InterfaceLUID == a.luid && iface.InterfaceIndex == address.InterfaceIndex && iface.InterfaceIndex != 0 && iface.OperStatus == winipcfg.IfOperStatusUp {
			a.index = iface.InterfaceIndex
			a.guid = iface.InterfaceGUID
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("adapter not preferred/up: addr=%v iface=%v", ae, ie)
		}
	}
	var nw *netstack.Net
	a.device, nw, err = netstack.CreateNetTUN([]netip.Addr{target.Addr()}, nil, 1500)
	if err != nil {
		return err
	}
	listener, err := nw.ListenTCPAddrPort(target)
	if err != nil {
		return err
	}
	a.peer = startDoHPeer(listener, cert, label, completeID, heldID)
	a.stopIn = make(chan struct{})
	a.doneIn = make(chan struct{})
	a.doneOut = make(chan struct{})
	go a.receive()
	go a.transmit()
	fmt.Printf("ADAPTER name=%s luid=%d index=%d source=%s metric=%d\n", a.name, a.luid, a.index, a.local, a.metric)
	return nil
}

func (a *adapterPeer) addRoute() error {
	if a.routeAdded {
		return errors.New("route already owned")
	}
	if e := a.luid.AddRoute(destPrefix, nextHop, a.metric); e != nil {
		return e
	}
	a.routeAdded = true
	return nil
}
func (a *adapterPeer) removeRoute() error {
	if !a.routeAdded {
		return errors.New("route not owned")
	}
	if e := a.luid.DeleteRoute(destPrefix, nextHop); e != nil {
		return e
	}
	a.routeAdded = false
	return nil
}

func tcpIPv4(b []byte) (source, dest netip.Addr, srcPort, dstPort uint16, syn bool, ok bool) {
	if len(b) < 40 || b[0]>>4 != 4 || b[9] != 6 {
		return
	}
	h := int(b[0]&15) * 4
	if h < 20 || len(b) < h+20 || int(binary.BigEndian.Uint16(b[2:4])) != len(b) || binary.BigEndian.Uint16(b[6:8])&0x3fff != 0 {
		return
	}
	source = netip.AddrFrom4([4]byte(b[12:16]))
	dest = netip.AddrFrom4([4]byte(b[16:20]))
	srcPort = binary.BigEndian.Uint16(b[h : h+2])
	dstPort = binary.BigEndian.Uint16(b[h+2 : h+4])
	syn = b[h+13]&0x12 == 0x02
	ok = true
	return
}

func (a *adapterPeer) receive() {
	defer close(a.doneIn)
	for {
		select {
		case <-a.stopIn:
			return
		default:
		}
		raw, e := a.session.ReceivePacket()
		if errors.Is(e, windows.ERROR_NO_MORE_ITEMS) {
			time.Sleep(2 * time.Millisecond)
			continue
		}
		if e != nil {
			a.bridgeErrors.Add(1)
			fmt.Printf("BRIDGE_IN_ERROR %v\n", e)
			return
		}
		// Wintun owns raw until release. Copy only exact fixture endpoint traffic.
		src, dst, _, dp, syn, ok := tcpIPv4(raw)
		if !ok || dst != target.Addr() || dp != target.Port() {
			a.session.ReleaseReceivePacket(raw)
			continue
		}
		a.inPackets.Add(1)
		if syn {
			a.syns.Add(1)
		}
		if src != a.local {
			a.wrongSource.Add(1)
			a.session.ReleaseReceivePacket(raw)
			continue
		}
		data := append([]byte(nil), raw...)
		a.session.ReleaseReceivePacket(raw)
		n, e := a.device.Write([][]byte{data}, 0)
		if e != nil || n != 1 {
			a.bridgeErrors.Add(1)
			fmt.Printf("BRIDGE_IN_WRITE_ERROR n=%d err=%v\n", n, e)
			return
		}
	}
}
func (a *adapterPeer) transmit() {
	defer close(a.doneOut)
	b := make([]byte, 65535)
	sizes := []int{0}
	for {
		n, e := a.device.Read([][]byte{b}, sizes, 0)
		if e != nil {
			if !a.closing.Load() {
				a.bridgeErrors.Add(1)
				fmt.Printf("BRIDGE_OUT_ERROR %v\n", e)
			}
			return
		}
		if n != 1 || sizes[0] < 0 || sizes[0] > len(b) {
			a.bridgeErrors.Add(1)
			return
		}
		p := b[:sizes[0]]
		src, dst, sp, _, _, ok := tcpIPv4(p)
		if !ok || src != target.Addr() || sp != target.Port() || dst != a.local {
			a.wrongSource.Add(1)
			continue
		}
		raw, e := a.session.AllocateSendPacket(len(p))
		if e != nil {
			a.bridgeErrors.Add(1)
			fmt.Printf("BRIDGE_OUT_ALLOC_ERROR %v\n", e)
			return
		}
		copy(raw, p)
		a.session.SendPacket(raw)
		a.outPackets.Add(1)
	}
}
func (a *adapterPeer) close() error {
	var result error
	a.closing.Store(true)
	if a.stopIn != nil {
		close(a.stopIn)
		<-a.doneIn
	}
	// Keep the receiver of netstack output alive while closing its HTTP and
	// TCP stack so a final packet cannot deadlock the close.
	if a.peer != nil {
		result = errors.Join(result, a.peer.close())
	}
	if a.device != nil {
		result = errors.Join(result, a.device.Close())
	}
	if a.doneOut != nil {
		<-a.doneOut
	}
	if a.routeAdded {
		e := a.removeRoute()
		fmt.Printf("CLEAN route name=%s err=%v\n", a.name, e)
		result = errors.Join(result, e)
	}
	if a.addrAdded {
		e := a.luid.DeleteIPAddress(netip.PrefixFrom(a.local, 32))
		fmt.Printf("CLEAN address name=%s err=%v\n", a.name, e)
		result = errors.Join(result, e)
	}
	if a.sessionOpen {
		a.session.End()
	}
	if a.adapter != nil {
		e := a.adapter.Close()
		fmt.Printf("CLEAN adapter name=%s err=%v\n", a.name, e)
		result = errors.Join(result, e)
	}
	if a.bridgeErrors.Load() != 0 || a.wrongSource.Load() != 0 {
		result = errors.Join(result, fmt.Errorf("bridge errors=%d wrong source=%d", a.bridgeErrors.Load(), a.wrongSource.Load()))
	}
	return result
}

func (a *adapterPeer) witness() error {
	addr, e := a.luid.IPAddress(a.local)
	if e != nil {
		return e
	}
	iface, e := a.luid.Interface()
	if e != nil {
		return e
	}
	if addr.InterfaceLUID != a.luid || addr.InterfaceIndex != a.index || addr.DadState != winipcfg.DadStatePreferred || addr.SkipAsSource || addr.OnLinkPrefixLength != 32 || addr.Address.Addr() != a.local || iface.InterfaceLUID != a.luid || iface.InterfaceIndex != a.index || iface.InterfaceGUID != a.guid || iface.OperStatus != winipcfg.IfOperStatusUp {
		return errors.New("address/interface witness changed")
	}
	var dest, source winipcfg.RawSockaddrInet
	if e = dest.SetAddr(target.Addr()); e != nil {
		return e
	}
	var route winipcfg.MibIPforwardRow2
	ret, _, _ := bestRouteProc.Call(0, 0, 0, uintptr(unsafe.Pointer(&dest)), 0, uintptr(unsafe.Pointer(&route)), uintptr(unsafe.Pointer(&source)))
	if ret != 0 {
		return syscall.Errno(ret)
	}
	if route.InterfaceLUID != a.luid || route.InterfaceIndex != a.index || route.DestinationPrefix.Prefix() != destPrefix || route.NextHop.Addr() != nextHop || route.Metric != a.metric || source.Addr() != a.local {
		return fmt.Errorf("route/source witness changed: luid=%d index=%d prefix=%s next=%s metric=%d source=%s", route.InterfaceLUID, route.InterfaceIndex, route.DestinationPrefix.Prefix(), route.NextHop.Addr(), route.Metric, source.Addr())
	}
	return nil
}
func waitWitness(a *adapterPeer) error {
	var e error
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		e = a.witness()
		if e == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return e
		}
	}
}

type owner struct {
	adapter *adapterPeer
	mu      sync.Mutex
	raw     *net.TCPConn
	retired atomic.Bool
	opened  atomic.Int32
}

func (o *owner) retire() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.retired.Store(true)
	if o.raw != nil {
		_ = o.raw.Close()
		o.raw = nil
	}
}
func (o *owner) verify() error {
	if o.retired.Load() {
		return errors.New("owner retired")
	}
	return o.adapter.witness()
}
func verifySocket(c *net.TCPConn, a *adapterPeer) error {
	if c.LocalAddr().(*net.TCPAddr).AddrPort().Addr().Unmap() != a.local || c.RemoteAddr().(*net.TCPAddr).AddrPort() != target {
		return fmt.Errorf("wrong endpoint: %s -> %s", c.LocalAddr(), c.RemoteAddr())
	}
	rc, e := c.SyscallConn()
	if e != nil {
		return e
	}
	var probe error
	e = rc.Control(func(fd uintptr) {
		v, err := windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf)
		if err != nil {
			probe = err
			return
		}
		if uint32(v) != a.index {
			probe = fmt.Errorf("IP_UNICAST_IF readback=%d expected=%d", v, a.index)
		}
	})
	return errors.Join(e, probe)
}
func (o *owner) open(pool *x509.CertPool) (*tls.Conn, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.retired.Load() {
		return nil, errors.New("owner retired before socket")
	}
	if o.raw != nil {
		return nil, errors.New("owner already has socket")
	}
	if e := o.adapter.witness(); e != nil {
		return nil, e
	}
	d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(o.adapter.local, 0)), Control: func(network, address string, rc syscall.RawConn) error {
		if network != "tcp4" || address != target.String() {
			return fmt.Errorf("unexpected dial %s %s", network, address)
		}
		if e := o.adapter.witness(); e != nil {
			return e
		}
		o.opened.Add(1)
		var seterr error
		e := rc.Control(func(fd uintptr) {
			seterr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, int(bits.ReverseBytes32(o.adapter.index)))
			if seterr != nil {
				return
			}
			v, err := windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf)
			if err != nil {
				seterr = err
				return
			}
			if uint32(v) != o.adapter.index {
				seterr = fmt.Errorf("bound interface readback=%d expected=%d", v, o.adapter.index)
			}
		})
		return errors.Join(e, seterr)
	}}
	conn, e := d.Dial("tcp4", target.String())
	if e != nil {
		return nil, e
	}
	raw := conn.(*net.TCPConn)
	success := false
	defer func() {
		if !success {
			_ = raw.Close()
		}
	}()
	if e = verifySocket(raw, o.adapter); e != nil {
		return nil, e
	}
	if e = o.adapter.witness(); e != nil {
		return nil, e
	}
	secure := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: target.Addr().String(), MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if e = secure.HandshakeContext(ctx); e != nil {
		return nil, e
	}
	st := secure.ConnectionState()
	if !st.HandshakeComplete || len(st.VerifiedChains) == 0 || st.NegotiatedProtocol != "http/1.1" {
		return nil, errors.New("unverified TLS")
	}
	if e = verifySocket(raw, o.adapter); e != nil {
		return nil, e
	}
	if e = o.adapter.witness(); e != nil {
		return nil, e
	}
	if e = raw.SetDeadline(time.Now().Add(15 * time.Second)); e != nil {
		return nil, e
	}
	o.raw = raw
	success = true
	fmt.Printf("TLS_OK source=%s iface=%d protocol=%s\n", raw.LocalAddr(), o.adapter.index, st.NegotiatedProtocol)
	return secure, nil
}
func (o *owner) watch(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			if e := o.verify(); e != nil {
				fmt.Printf("RETIRE witness=%v\n", e)
				o.retire()
				return
			}
		}
	}
}
func (o *owner) request(c *tls.Conn, r *bufio.Reader, id uint16) (*http.Response, error) {
	if e := o.verify(); e != nil {
		return nil, e
	}
	req, e := http.NewRequest("POST", "https://"+target.String()+"/dns-query", bytes.NewReader(query(id)))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	if e = req.Write(c); e != nil {
		return nil, e
	}
	resp, e := http.ReadResponse(r, req)
	if e != nil {
		return nil, e
	}
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/dns-message" || resp.ContentLength != int64(len(reply(id, 0))) {
		return nil, fmt.Errorf("bad DoH response status=%d length=%d", resp.StatusCode, resp.ContentLength)
	}
	return resp, nil
}
func complete(o *owner, c *tls.Conn, r *bufio.Reader, id uint16, label byte) error {
	resp, e := o.request(c, r, id)
	if e != nil {
		return e
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 1025))
	_ = resp.Body.Close()
	if e != nil || !bytes.Equal(b, reply(id, label)) {
		return fmt.Errorf("wrong exact DNS reply id=%d payload=%x err=%v", id, b, e)
	}
	if e = o.verify(); e != nil {
		return e
	}
	fmt.Printf("EXACT_DOH id=%d answer=192.0.2.%d bytes=%d\n", id, label, len(b))
	return nil
}
func run() (err error) {
	cert, pool, e := makeFixtureTLS(target.Addr())
	if e != nil {
		return e
	}
	var random [4]byte
	if _, e = rand.Read(random[:]); e != nil {
		return e
	}
	tag := fmt.Sprintf("%x", random)
	a := &adapterPeer{name: "VentoQA-DoH-A-" + tag, local: netip.MustParseAddr("198.18.221.1"), metric: 3}
	b := &adapterPeer{name: "VentoQA-DoH-B-" + tag, local: netip.MustParseAddr("198.18.221.2"), metric: 30000}
	defer func() { err = errors.Join(err, b.close(), a.close()) }()
	if e = b.init(cert, 42, 1003, 0); e != nil {
		return e
	}
	if e = a.init(cert, 41, 1001, 1002); e != nil {
		return e
	}
	if e = b.addRoute(); e != nil {
		return e
	}
	if e = a.addRoute(); e != nil {
		return e
	}
	if e = waitWitness(a); e != nil {
		return fmt.Errorf("initial route: %w", e)
	}
	old := &owner{adapter: a}
	defer old.retire()
	ca, e := old.open(pool)
	if e != nil {
		return fmt.Errorf("A: %w", e)
	}
	ar := bufio.NewReader(ca)
	if e = complete(old, ca, ar, 1001, 41); e != nil {
		return e
	}
	held, e := old.request(ca, ar, 1002)
	if e != nil {
		return e
	}
	var prefix [8]byte
	if _, e = io.ReadFull(held.Body, prefix[:]); e != nil || !bytes.Equal(prefix[:], reply(1002, 41)[:8]) {
		return fmt.Errorf("held prefix: %x %v", prefix, e)
	}
	select {
	case <-a.peer.holdReady:
	case <-time.After(time.Second):
		return errors.New("held peer marker missing")
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go old.watch(stop, done)
	defer func() { close(stop); <-done }()
	readDone := make(chan error, 1)
	go func() { _, e := io.ReadAll(held.Body); readDone <- e }()
	start := time.Now()
	if e = a.removeRoute(); e != nil {
		return e
	}
	if e = waitWitness(b); e != nil {
		return fmt.Errorf("replacement route: %w", e)
	}
	select {
	case re := <-readDone:
		var ne net.Error
		if re == nil || errors.As(re, &ne) && ne.Timeout() || !old.retired.Load() {
			return fmt.Errorf("held read did not fail closed: %v retired=%v", re, old.retired.Load())
		}
		fmt.Printf("HELD_CLOSED ms=%d error=%v\n", time.Since(start).Milliseconds(), re)
	case <-time.After(2 * time.Second):
		return errors.New("held read still open after route loss")
	}
	if _, e = old.open(pool); e == nil || old.opened.Load() != 1 {
		return errors.New("retired owner opened socket")
	}
	if b.inPackets.Load() != 0 || b.syns.Load() != 0 || b.peer.accepted.Load() != 0 {
		return errors.New("replacement peer saw traffic before authorization")
	}
	fresh := &owner{adapter: b}
	defer fresh.retire()
	cb, e := fresh.open(pool)
	if e != nil {
		return fmt.Errorf("B: %w", e)
	}
	if e = complete(fresh, cb, bufio.NewReader(cb), 1003, 42); e != nil {
		return e
	}
	fresh.retire()
	if e = a.addRoute(); e != nil {
		return e
	}
	if e = waitWitness(a); e != nil {
		return fmt.Errorf("restored original route: %w", e)
	}
	if _, e = old.open(pool); e == nil || old.opened.Load() != 1 {
		return errors.New("old owner revived after route restore")
	}
	if a.peer.complete.Load() != 1 || a.peer.held.Load() != 1 || a.peer.accepted.Load() != 1 || b.peer.complete.Load() != 1 || b.peer.held.Load() != 0 || b.peer.accepted.Load() != 1 || a.peer.bad.Load()+b.peer.bad.Load() != 0 || a.syns.Load() < 1 || b.syns.Load() < 1 || a.inPackets.Load() == 0 || a.outPackets.Load() == 0 || b.inPackets.Load() == 0 || b.outPackets.Load() == 0 || a.bridgeErrors.Load()+b.bridgeErrors.Load()+a.wrongSource.Load()+b.wrongSource.Load() != 0 {
		return errors.New("unexpected peer or packet counters")
	}
	fmt.Printf("COUNTERS A_in=%d A_out=%d A_syn=%d B_in=%d B_out=%d B_syn=%d\n", a.inPackets.Load(), a.outPackets.Load(), a.syns.Load(), b.inPackets.Load(), b.outPackets.Load(), b.syns.Load())
	fmt.Println("WINDOWS_PINNED_DOH_PASS exact_tls=2 held=1 route_loss=1 stale_no_socket=1 restored_no_reopen=1 denied_peer_requests=0")
	return nil
}
func main() {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_OS") != "Windows" || os.Getenv("VENTO_DISPOSABLE_WINTUN_DOH_QA") != "1" {
		fmt.Fprintln(os.Stderr, "disposable Windows runner required")
		os.Exit(2)
	}
	if e := run(); e != nil {
		fmt.Printf("FAIL %v\n", e)
		os.Exit(1)
	}
	fmt.Println("WINDOWS_PINNED_DOH_CLEANUP_PASS")
}
