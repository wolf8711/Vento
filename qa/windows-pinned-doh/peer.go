package main

// Controlled DNS-over-HTTPS witness. The listener is supplied by the isolated
// virtual peer; there is no resolver, proxy, fallback, or external network use.
import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

var target = netip.MustParseAddrPort("198.18.221.100:38922")

func makeFixtureTLS(ip netip.Addr) (tls.Certificate, *x509.CertPool, error) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return tls.Certificate{}, nil, e
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(72411), Subject: pkix.Name{CommonName: "Vento isolated DoH QA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true, IPAddresses: []net.IP{net.IP(ip.AsSlice())}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if e != nil {
		return tls.Certificate{}, nil, e
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		return tls.Certificate{}, nil, e
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, pool, nil
}

// The DNS wire message is deliberately fixed and never resolved; a unique ID
// distinguishes each request. Responses contain one RFC 5737 documentation IP.
func query(id uint16) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b, id)
	b[2] = 1
	b[5] = 1
	return append(b, 5, 'v', 'e', 'n', 't', 'o', 7, 'f', 'i', 'x', 't', 'u', 'r', 'e', 7, 'i', 'n', 'v', 'a', 'l', 'i', 'd', 0, 0, 1, 0, 1)
}
func reply(id uint16, label byte) []byte {
	b := query(id)
	b[2] = 0x81
	b[3] = 0x80
	b[7] = 1
	return append(b, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, label)
}

type dohPeer struct {
	label                         byte
	completeID, heldID            uint16
	accepted, complete, held, bad atomic.Int32
	holdReady                     chan struct{}
	release                       chan struct{}
	releaseOnce                   sync.Once
	server                        *http.Server
	serveDone                     chan error
}

func startDoHPeer(l net.Listener, cert tls.Certificate, label byte, completeID, heldID uint16) *dohPeer {
	p := &dohPeer{label: label, completeID: completeID, heldID: heldID, holdReady: make(chan struct{}), release: make(chan struct{}), serveDone: make(chan error, 1)}
	p.server = &http.Server{ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 4 * time.Second, IdleTimeout: 30 * time.Second, ConnState: func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			p.accepted.Add(1)
		}
	}, Handler: http.HandlerFunc(p.serve)}
	go func() {
		p.serveDone <- p.server.Serve(tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}))
	}()
	return p
}
func (p *dohPeer) serve(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	body, e := io.ReadAll(io.LimitReader(r.Body, 1025))
	if e != nil || len(body) < 2 || r.Method != "POST" || r.URL.Path != "/dns-query" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/dns-message" || r.Header.Get("Accept") != "application/dns-message" {
		p.bad.Add(1)
		w.WriteHeader(400)
		return
	}
	id := binary.BigEndian.Uint16(body)
	if !bytes.Equal(body, query(id)) {
		p.bad.Add(1)
		w.WriteHeader(400)
		return
	}
	b := reply(id, p.label)
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	switch {
	case id == p.completeID && p.complete.CompareAndSwap(0, 1):
		_, _ = w.Write(b)
	case p.heldID != 0 && id == p.heldID && p.held.CompareAndSwap(0, 1):
		// Deliberately never send the remainder unless fixture cleanup is reached.
		// The client must close locally after route loss; timeout is NOT success.
		_, _ = w.Write(b[:8])
		w.(http.Flusher).Flush()
		close(p.holdReady)
		select {
		case <-r.Context().Done():
		case <-p.release:
		}
	default:
		p.bad.Add(1)
		w.WriteHeader(400)
	}
}
func (p *dohPeer) close() error {
	p.releaseOnce.Do(func() { close(p.release) })
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	e := p.server.Shutdown(ctx)
	if e != nil {
		_ = p.server.Close()
	}
	select {
	case se := <-p.serveDone:
		if se != nil && !errors.Is(se, http.ErrServerClosed) && e == nil {
			e = se
		}
	case <-ctx.Done():
		if e == nil {
			e = ctx.Err()
		}
	}
	return e
}
