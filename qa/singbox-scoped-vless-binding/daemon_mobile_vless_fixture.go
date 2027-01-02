package daemon

// Disposable fixed emulator QA configuration. The ordinary mobile bridge
// does not accept a VLESS plan. No provider data, dynamic endpoints, or
// production authorization is supplied by this constructor.
import (
	"crypto/sha256"
	"github.com/sagernet/sing-box/adapter"
)

const VentoQAMobileVLESSConfig = `{"log":{"level":"warn"},"inbounds":[{"type":"tun","tag":"tun-in","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],"mtu":1500,"auto_route":true,"strict_route":true,"stack":"gvisor"}],"outbounds":[{"type":"selector","tag":"auto","outbounds":["peer-a","peer-b"],"default":"peer-a"},{"type":"vless","tag":"peer-a","server":"10.0.2.2","server_port":38081,"uuid":"d0ccef29-07a1-4f4a-9c95-df2bbd6440c1","network":"tcp"},{"type":"vless","tag":"peer-b","server":"10.0.2.2","server_port":38082,"uuid":"d0ccef29-07a1-4f4a-9c95-df2bbd6440c1","network":"tcp"}],"route":{"auto_detect_interface":true,"rules":[{"ip_cidr":["10.0.2.2/32"],"port":[38090],"action":"route","outbound":"auto"},{"ip_cidr":["10.0.2.2/32"],"port":[38091],"action":"route","outbound":"peer-b"},{"action":"reject"}],"final":"auto"}}`

func NewVentoQAMobileVLESSCommandScopedService(options ServiceOptions) (*StartedService, error) {
	return newVentoQAScopedService(options, ventoQAPlan{Version: 1, Digest: sha256.Sum256([]byte(VentoQAMobileVLESSConfig)), Paths: [][]adapter.VentoTestMember{{{Tag: "auto", Type: "selector"}, {Tag: "peer-a", Type: "vless"}}}, fixtureVLESS: true})
}
