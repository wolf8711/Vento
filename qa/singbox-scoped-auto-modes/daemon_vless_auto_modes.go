package daemon

// Disposable fixed loopback QA: two authorized AUTO members and one denied
// member. Startup health probes must never create a socket to the denied one.
import (
	"crypto/sha256"
	"fmt"
	"github.com/sagernet/sing-box/adapter"
)

func NewVentoQAVLESSModeCommandScopedService(options ServiceOptions, mode string, portA, portB, portC, healthPort uint16) (*StartedService, string, error) {
	seen := map[uint16]bool{}
	for _, port := range []uint16{portA, portB, portC, healthPort} {
		if port < 1024 || seen[port] {
			return nil, "", errVentoQALifecycle
		}
		seen[port] = true
	}
	var modeOptions string
	switch mode {
	case "failover":
		modeOptions = `"mode":"failover",`
	case "balancer":
		modeOptions = `"mode":"balancer","balancer":{"pool":2,"pool_tolerance":0,"sticky_hash":["none"]},`
	default:
		return nil,"",errVentoQALifecycle
	}
	config := fmt.Sprintf(`{"log":{"level":"warn"},"outbounds":[{"type":"urltest","tag":"auto",%s"outbounds":["peer-a","peer-b","peer-c"],"url":"http://127.0.0.1:%d/health","interval":"60s","idle_timeout":"120s"},{"type":"vless","tag":"peer-a","server":"127.0.0.1","server_port":%d,"uuid":"d0ccef29-07a1-4f4a-9c95-df2bbd6440c1","network":"tcp"},{"type":"vless","tag":"peer-b","server":"127.0.0.1","server_port":%d,"uuid":"d0ccef29-07a1-4f4a-9c95-df2bbd6440c1","network":"tcp"},{"type":"vless","tag":"peer-c","server":"127.0.0.1","server_port":%d,"uuid":"d0ccef29-07a1-4f4a-9c95-df2bbd6440c1","network":"tcp"}],"route":{"final":"auto"}}`, modeOptions, healthPort, portA, portB, portC)
	started, err := newVentoQAScopedService(options, ventoQAPlan{Version: 1, Digest: sha256.Sum256([]byte(config)), Paths: [][]adapter.VentoTestMember{
		{{Tag: "auto", Type: "urltest"}, {Tag: "peer-a", Type: "vless"}},
		{{Tag: "auto", Type: "urltest"}, {Tag: "peer-b", Type: "vless"}},
	}, fixtureVLESS: true})
	if err != nil {
		return nil, "", err
	}
	return started, config, nil
}
