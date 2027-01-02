package libbox

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func qaMobilePlan(config string) string {
	h := sha256.Sum256([]byte(config))
	p := ventoQAMobilePlan{Version: 1, SHA256: hex.EncodeToString(h[:]), Paths: [][]ventoQAMobileMember{{{Tag: "auto", Type: "selector"}, {Tag: "peer-a", Type: "direct", AllowDirect: true}}}}
	b, _ := json.Marshal(p)
	return string(b)
}

type qaMobilePlatform struct {
	PlatformInterface
	starts, closes, enumerates atomic.Int32
}

func (p *qaMobilePlatform) LocalDNSTransport() LocalDNSTransport        { return nil }
func (p *qaMobilePlatform) UsePlatformAutoDetectInterfaceControl() bool { return false }
func (p *qaMobilePlatform) UnderNetworkExtension() bool                 { return false }
func (p *qaMobilePlatform) IncludeAllNetworks() bool                    { return false }
func (p *qaMobilePlatform) ReadWIFIState() *WIFIState                   { return nil }
func (p *qaMobilePlatform) ClearDNSCache()                              {}
func (p *qaMobilePlatform) UsePlatformShell() bool                      { return false }
func (p *qaMobilePlatform) UsePlatformBridge() bool                     { return false }
func (p *qaMobilePlatform) StartDefaultInterfaceMonitor(listener InterfaceUpdateListener) error {
	p.starts.Add(1)
	iface, e := net.InterfaceByName("lo")
	if e != nil {
		return e
	}
	listener.UpdateDefaultInterface(iface.Name, int32(iface.Index), false, false)
	return nil
}
func (p *qaMobilePlatform) CloseDefaultInterfaceMonitor(listener InterfaceUpdateListener) error {
	p.closes.Add(1)
	return nil
}
func (p *qaMobilePlatform) GetInterfaces() (NetworkInterfaceIterator, error) {
	p.enumerates.Add(1)
	interfaces, e := net.Interfaces()
	if e != nil {
		return nil, e
	}
	var rows []*NetworkInterface
	for _, iface := range interfaces {
		addrs, e := iface.Addrs()
		if e != nil {
			return nil, e
		}
		var prefixes []string
		for _, addr := range addrs {
			prefixes = append(prefixes, addr.String())
		}
		rows = append(rows, &NetworkInterface{Index: int32(iface.Index), Name: iface.Name, MTU: int32(iface.MTU), Addresses: newIterator(prefixes), Flags: 1, Type: InterfaceTypeOther})
	}
	return newIterator(rows), nil
}
func TestVentoQAMobileBoundary(t *testing.T) {
	qaCommandSetup(t)
	p := &qaMobilePlatform{}
	plan := qaMobilePlan(qaCommandConfig)
	for _, bad := range []string{"", plan + " ", strings.Replace(plan, "\"version\":1", "\"version\":1,\"version\":1", 1), strings.Replace(plan, "\"version\":1", "\"version\":2", 1), strings.Replace(plan, "\"version\":1", "\"extra\":true,\"version\":1", 1), strings.Replace(plan, ",\"allowDirect\":false", "", 1), strings.Repeat("x", 512*1024+1)} {
		if c, e := NewVentoQACommandServer(qaCommandHandler{}, p, bad); e == nil || c != nil {
			t.Fatal("invalid plan accepted")
		}
	}
	if p.starts.Load() != 0 || p.enumerates.Load() != 0 {
		t.Fatal("invalid plan used platform")
	}
	c, e := NewVentoQACommandServer(qaCommandHandler{}, p, plan)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if e = c.StartOrReloadService(qaCommandConfig, nil); e != nil {
		t.Fatal(e)
	}
	if p.starts.Load() != 1 || p.enumerates.Load() == 0 {
		t.Fatal("actual platform wrapper not reached", p.starts.Load(), p.enumerates.Load())
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer origin.Close()
	qaCommandHTTP(t, c, origin.URL, true)
	if e = c.CloseService(); e != nil || p.closes.Load() != 1 {
		t.Fatal("platform retirement", e, p.closes.Load())
	}
	if e = c.StartOrReloadService(qaCommandConfig, nil); e == nil {
		t.Fatal("retired owner accepted")
	}
	fmt.Println("VENTO_QA_MOBILE_BOUNDARY_PASS malformed=7 platform_start=1 platform_close=1 http204=1 retired=1")
}
