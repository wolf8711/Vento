package libbox

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/daemon"
	"github.com/sagernet/sing/service"
)

const qaCommandConfig = `{
 "log":{"level":"error"},
 "outbounds":[
  {"type":"selector","tag":"auto","outbounds":["peer-a","peer-b"],"default":"peer-a"},
  {"type":"direct","tag":"peer-a"},
  {"type":"direct","tag":"peer-b"}
 ],
 "route":{"final":"auto"}
}`

type qaCommandHandler struct{ CommandServerHandler }

func (qaCommandHandler) WriteDebugMessage(string) {}

// The upstream config-check stub deliberately returns os.ErrInvalid from
// interfaceMonitorStub.Start. Runtime QA instead uses the normal Linux
// kernel network monitors, with no TUN and no route-table mutation.
type qaCommandRuntimePlatform struct{ *platformInterfaceStub }

func (qaCommandRuntimePlatform) UsePlatformDefaultInterfaceMonitor() bool { return false }
func (qaCommandRuntimePlatform) UsePlatformAutoDetectInterfaceControl() bool { return false }

func qaCommandSetup(t *testing.T) {
	t.Helper()
	// No Setup(): avoid modifying global stderr in the test process.
	sBasePath, sWorkingPath, sTempPath = t.TempDir(), t.TempDir(), t.TempDir()
	sUserID, sGroupID = os.Getuid(), os.Getgid()
	sLogMaxLines = 32
	sOOMKillerEnabled, sPowerReportEnabled = false, false
}
func qaNewCommand(t *testing.T, config string) *CommandServer {
	t.Helper()
	cmd, err := newCommandServerVentoQA(qaCommandHandler{}, nil, func(opts daemon.ServiceOptions) (*daemon.StartedService, error) {
		// The actual mobile platform adapter is not exercised on Linux. Use the
		// Linux runtime stub with real network monitors, never install a TUN.
		opts.Context = service.ContextWith[adapter.PlatformInterface](opts.Context, qaCommandRuntimePlatform{&platformInterfaceStub{}})
		return daemon.NewVentoQACommandScopedService(opts, sha256.Sum256([]byte(config)), [][]adapter.VentoTestMember{{
			{Tag: "auto", Type: "selector"}, {Tag: "peer-a", Type: "direct", AllowDirect: true},
		}})
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cmd.Close)
	return cmd
}
func qaCommandHTTP(t *testing.T, cmd *CommandServer, url string, allow bool) {
	t.Helper()
	transport := &http.Transport{DialContext: cmd.dialContext, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	response, err := client.Get(url)
	if !allow {
		if response != nil {
			response.Body.Close()
		}
		if !errors.Is(err, adapter.ErrVentoTestSelectionDenied) {
			t.Fatalf("denied route returned wrong result: %v", err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	_, err = io.Copy(io.Discard, response.Body)
	if err != nil || response.StatusCode != 204 {
		t.Fatalf("actual command dial: %v / %d", err, response.StatusCode)
	}
}
func TestVentoQACommandBridge(t *testing.T) {
	qaCommandSetup(t)
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); w.WriteHeader(204) }))
	defer origin.Close()
	a, b := qaNewCommand(t, qaCommandConfig), qaNewCommand(t, qaCommandConfig)
	if err := a.StartOrReloadService(qaCommandConfig, nil); err != nil {
		t.Fatal(err)
	}
	if err := b.StartOrReloadService(qaCommandConfig, nil); err != nil {
		t.Fatal(err)
	}
	first := a.Instance()
	if first == nil || b.Instance() == nil || first == b.Instance() || !adapter.VentoQAHasScope(first.Context()) {
		t.Fatal("missing exact scoped command instance")
	}
	qaCommandHTTP(t, a, origin.URL, true)
	qaCommandHTTP(t, b, origin.URL, true)
	if err := a.StartOrReloadService(qaCommandConfig, &OverrideOptions{}); err == nil {
		t.Fatal("mutable override admitted")
	}
	if err := a.StartOrReloadService(qaCommandConfig, nil); err == nil || a.Instance() != first {
		t.Fatal("reload replaced live owner")
	}
	if _, err := a.SelectOutbound(context.Background(), &daemon.SelectOutboundRequest{GroupTag: "auto", OutboundTag: "peer-b"}); err != nil {
		t.Fatal(err)
	}
	qaCommandHTTP(t, a, origin.URL, false)
	if hits.Load() != 2 {
		t.Fatal("unapproved leaf reached origin")
	}
	if _, err := a.SelectOutbound(context.Background(), &daemon.SelectOutboundRequest{GroupTag: "auto", OutboundTag: "peer-a"}); err != nil {
		t.Fatal(err)
	}
	qaCommandHTTP(t, a, origin.URL, true)
	if err := a.CloseService(); err != nil || a.Instance() != nil {
		t.Fatalf("close: %v", err)
	}
	if err := a.StartOrReloadService(qaCommandConfig, nil); err == nil {
		t.Fatal("retired owner reused")
	}
	qaCommandHTTP(t, b, origin.URL, true)
	if hits.Load() != 4 {
		t.Fatalf("want 4 exact HTTP requests, got %d", hits.Load())
	}
	// Wrong config consumes its own owner, cannot affect sibling.
	c := qaNewCommand(t, qaCommandConfig)
	if err := c.StartOrReloadService(qaCommandConfig+" ", nil); err == nil {
		t.Fatal("wrong digest admitted")
	}
	if err := c.StartOrReloadService(qaCommandConfig, nil); err == nil || c.Instance() != nil {
		t.Fatal("failed owner reused")
	}
	qaCommandHTTP(t, b, origin.URL, true)
	if hits.Load() != 5 {
		t.Fatal("sibling did not survive")
	}
	fmt.Println("VENTO_QA_COMMAND_BRIDGE_PASS boxes=2 http204=5 denied_payload=0 override_rejected=1 exact_digest=1 retirement=1 sibling_alive=1")
}
