// Isolated capability test, NOT Vento product code. Windows amd64 only.
// The C++ parent owns a synthetic /32 on a disposable Wintun adapter.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var server = netip.MustParseAddr("198.18.222.100")
var best = syscall.NewLazyDLL("iphlpapi.dll").NewProc("GetBestInterface")

func routeMatches(index uint32) bool {
	var got uint32
	a := server.As4()
	rc, _, _ := best.Call(uintptr(binary.LittleEndian.Uint32(a[:])), uintptr(unsafe.Pointer(&got)))
	return rc == 0 && got == index && got != 0
}
func makeQuery(name string) ([]byte, error) {
	q := make([]byte, 12)
	if _, e := rand.Read(q[:2]); e != nil {
		return nil, e
	}
	q[2] = 1
	q[5] = 1
	if !strings.HasSuffix(name, ".fixture.test.") {
		return nil, fmt.Errorf("non-fixture name")
	}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("label")
		}
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	return append(q, 0, 0, 1, 0, 1), nil
}
func exact(query, answer []byte) bool {
	if len(answer) != len(query)+16 {
		return false
	}
	return bytes.Equal(query[:2], answer[:2]) &&
		bytes.Equal(answer[2:12], []byte{0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0}) &&
		bytes.Equal(query[12:], answer[12:len(query)]) &&
		bytes.Equal(answer[len(query):], []byte{0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 77})
}

// Windows WSACMSGHDR on amd64 has 16-byte header; IP_PKTINFO length 24.
// Strict sender, flags, exact destination address and interface on read.
func pktinfo(b []byte, src netip.Addr, index uint32) bool {
	matched := false
	for len(b) > 0 {
		if len(b) < 16 {
			return false
		}
		n := binary.LittleEndian.Uint64(b[:8])
		if n < 16 || n > uint64(len(b)) {
			return false
		}
		if binary.LittleEndian.Uint32(b[8:12]) == 0 && binary.LittleEndian.Uint32(b[12:16]) == 19 {
			if matched || n != 24 || netip.AddrFrom4([4]byte(b[16:20])) != src || binary.LittleEndian.Uint32(b[20:24]) != index {
				return false
			}
			matched = true
		}
		aligned := (n + 7) &^ uint64(7)
		if aligned > uint64(len(b)) {
			return matched && n == uint64(len(b))
		}
		b = b[aligned:]
	}
	return matched
}
func run() int {
	if len(os.Args) != 6 {
		return 2
	}
	ix, e := strconv.ParseUint(os.Args[1], 10, 32)
	if e != nil || ix == 0 {
		return 2
	}
	idx := uint32(ix)
	src, e := netip.ParseAddr(os.Args[2])
	if e != nil || !src.Is4() {
		return 2
	}
	if src != netip.MustParseAddr("198.18.222.101") && src != netip.MustParseAddr("198.18.222.102") {
		return 2
	}
	name, mode, cancelFile := os.Args[3], os.Args[4], os.Args[5]
	if !routeMatches(idx) {
		if mode == "denied" {
			fmt.Println("GO_DNS_ADMISSION_DENIED")
			return 12
		}
		return 3
	}
	if mode == "denied" {
		return 4
	}
	q, e := makeQuery(name)
	if e != nil {
		return 5
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var opt [4]byte
	binary.BigEndian.PutUint32(opt[:], idx)
	dial := net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, 0)),
		Control: func(network, address string, c syscall.RawConn) error {
			if network != "udp4" || !routeMatches(idx) {
				return fmt.Errorf("route")
			}
			var optErr error
			controlErr := c.Control(func(fd uintptr) {
				h := syscall.Handle(fd)
				// Winsock IP_UNICAST_IF=31: network DWORD on set, host order on read.
				if e := syscall.SetsockoptInt(h, syscall.IPPROTO_IP, 31, int(binary.LittleEndian.Uint32(opt[:]))); e != nil {
					optErr = e
					return
				}
				actual, e := syscall.GetsockoptInt(h, syscall.IPPROTO_IP, 31)
				if e != nil || uint32(actual) != idx {
					optErr = fmt.Errorf("interface readback %d %v", actual, e)
					return
				}
				optErr = syscall.SetsockoptInt(h, syscall.IPPROTO_IP, 19, 1) // IP_PKTINFO
			})
			if controlErr != nil {
				return controlErr
			}
			return optErr
		}}
	dest := netip.AddrPortFrom(server, 53)
	raw, e := dial.DialContext(ctx, "udp4", dest.String())
	if e != nil {
		fmt.Println("GO_DNS_DIAL", e)
		return 6
	}
	conn, ok := raw.(*net.UDPConn)
	if !ok {
		raw.Close()
		return 7
	}
	defer conn.Close()
	// Cancellation is issued by the parent only after observing the held UDP
	// request on the exact Wintun ring. Polling stops and joins before exit.
	stop, joined := make(chan struct{}), make(chan struct{})
	cancelled := make(chan struct{})
	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		defer close(joined)
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				conn.Close()
				return
			case <-ticker.C:
				if _, e := os.Stat(cancelFile); e == nil {
					close(cancelled)
					conn.Close()
					return
				}
				if !routeMatches(idx) {
					conn.Close()
					return
				}
			}
		}
	}()
	defer func() { close(stop); <-joined }()
	if conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr() != src ||
		conn.RemoteAddr().(*net.UDPAddr).AddrPort() != dest || !routeMatches(idx) {
		return 8
	}
	deadline, _ := ctx.Deadline()
	if e = conn.SetDeadline(deadline); e != nil {
		return 8
	}
	if n, e := conn.Write(q); e != nil || n != len(q) {
		return 9
	}
	fmt.Printf("GO_DNS_SENT index=%d source=%s id=%d\n", idx, src, binary.BigEndian.Uint16(q[:2]))
	var data [512]byte
	var oob [128]byte
	rejected := 0
	for rejected < 8 {
		n, on, flags, sender, e := conn.ReadMsgUDPAddrPort(data[:], oob[:])
		if e != nil {
			select {
			case <-cancelled:
				if mode == "held" {
					fmt.Println("GO_DNS_CANCELLED joined_on_exit=1")
					return 10
				}
			default:
			}
			if mode == "wrong" && rejected == 1 && (ctx.Err() != nil || time.Now().After(deadline) || isTimeout(e)) {
				fmt.Println("GO_DNS_WRONG_ID rejected=1")
				return 11
			}
			fmt.Println("GO_DNS_READ", e, "rejected", rejected)
			return 13
		}
		select {
		case <-cancelled:
			return 14
		default:
		}
		if !routeMatches(idx) || ctx.Err() != nil {
			return 14
		}
		pm := pktinfo(oob[:on], src, idx)
		fmt.Printf("GO_DNS_RECEIVE sender=%s flags=%d oob=%d pktinfo=%t id_match=%t\n", sender, flags, on, pm, n >= 2 && bytes.Equal(data[:2], q[:2]))
		if flags != 0 || sender != dest || !pm {
			return 17 // ingress identity itself was not proven
		}
		if !exact(q, data[:n]) {
			if mode != "wrong" || n < 2 || bytes.Equal(data[:2], q[:2]) {
				return 18
			}
			rejected++
			continue
		}
		if mode != "exact" {
			return 15
		}
		fmt.Println("GO_DNS_EXACT sender=1 ingress=1 response=1")
		return 0
	}
	return 16
}
func isTimeout(e error) bool { n, ok := e.(net.Error); return ok && n.Timeout() }
func main()                  { os.Exit(run()) }
