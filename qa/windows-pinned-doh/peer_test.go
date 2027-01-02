package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

func TestControlledPeerTLSAndHeldResponse(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	cert, pool, e := makeFixtureTLS(ip)
	if e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	p := startDoHPeer(listener, cert, 42, 1001, 1002)
	defer func() {
		if e := p.close(); e != nil {
			t.Error(e)
		}
	}()
	conn, e := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp4", listener.Addr().String(), &tls.Config{RootCAs: pool, ServerName: ip.String(), MinVersion: tls.VersionTLS12})
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	reader := bufio.NewReader(conn)
	send := func(id uint16) *http.Response {
		req, e := http.NewRequest("POST", "https://"+listener.Addr().String()+"/dns-query", bytes.NewReader(query(id)))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		if e = req.Write(conn); e != nil {
			t.Fatal(e)
		}
		resp, e := http.ReadResponse(reader, req)
		if e != nil {
			t.Fatal(e)
		}
		if resp.StatusCode != 200 {
			t.Fatal(resp.StatusCode)
		}
		return resp
	}
	r := send(1001)
	b, e := io.ReadAll(r.Body)
	r.Body.Close()
	if e != nil || !bytes.Equal(b, reply(1001, 42)) {
		t.Fatal(e, b)
	}
	r = send(1002)
	var part [8]byte
	if _, e = io.ReadFull(r.Body, part[:]); e != nil || !bytes.Equal(part[:], reply(1002, 42)[:8]) {
		t.Fatal(e, part)
	}
	select {
	case <-p.holdReady:
	case <-time.After(time.Second):
		t.Fatal("held marker absent")
	}
	conn.Close()
	if p.complete.Load() != 1 || p.held.Load() != 1 || p.accepted.Load() != 1 || p.bad.Load() != 0 {
		t.Fatal("unexpected peer counters")
	}
}
