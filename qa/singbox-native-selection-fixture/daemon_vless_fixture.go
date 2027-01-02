package daemon

// Disposable QA only. The ordinary JNI constructor cannot opt into this
// exception. All config bytes are authored here: literal loopback, two VLESS
// TCP peers, no TLS-to-peer, mux, detour, transport, UDP or dynamic provider.
// This is an isolated transport experiment, NOT a production admission rule.
import (
	"crypto/sha256"
	"fmt"
	"github.com/sagernet/sing-box/adapter"
)

func NewVentoQAVLESSCommandScopedService(options ServiceOptions, portA, portB uint16) (*StartedService, string, error) {
	if portA < 1024 || portB < 1024 || portA == portB {
		return nil, "", errVentoQALifecycle
	}
	config := fmt.Sprintf(`{"log":{"level":"error"},"outbounds":[{"type":"selector","tag":"auto","outbounds":["peer-a","peer-b"],"default":"peer-a"},{"type":"vless","tag":"peer-a","server":"127.0.0.1","server_port":%d,"uuid":"d0ccef29-07a1-4f4a-9c95-df2bbd6440c1","network":"tcp"},{"type":"vless","tag":"peer-b","server":"127.0.0.1","server_port":%d,"uuid":"d0ccef29-07a1-4f4a-9c95-df2bbd6440c1","network":"tcp"}],"route":{"final":"auto"}}`, portA, portB)
	started, err := newVentoQAScopedService(options, ventoQAPlan{Version: 1, Digest: sha256.Sum256([]byte(config)), Paths: [][]adapter.VentoTestMember{{{Tag: "auto", Type: "selector"}, {Tag: "peer-a", Type: "vless"}}}, fixtureVLESS: true})
	if err != nil {
		return nil, "", err
	}
	return started, config, nil
}
