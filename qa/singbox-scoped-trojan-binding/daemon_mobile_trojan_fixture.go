package daemon

// Dedicated Android emulator QA-only TLS Trojan constructor. The standard
// mobile plan still rejects Trojan; no arbitrary destination or provider data.
import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"

	"github.com/sagernet/sing-box/adapter"
)

func VentoQAMobileTrojanConfig(caDER []byte) (string, error) {
	if len(caDER) == 0 || len(caDER) > 8192 {
		return "", errVentoQALifecycle
	}
	cert, err := x509.ParseCertificate(caDER)
	if err != nil || !cert.IsCA || cert.VerifyHostname("10.0.2.2") != nil {
		return "", errVentoQALifecycle
	}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	tlsJSON, err := json.Marshal(map[string]any{"enabled": true, "server_name": "10.0.2.2", "certificate": []string{ca}})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(`{"log":{"level":"warn"},"inbounds":[{"type":"tun","tag":"tun-in","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],"mtu":1500,"auto_route":true,"strict_route":true,"stack":"gvisor"}],"outbounds":[{"type":"selector","tag":"auto","outbounds":["peer-a","peer-b"],"default":"peer-a"},{"type":"trojan","tag":"peer-a","server":"10.0.2.2","server_port":38081,"password":"vento-fixture-only-trojan","network":"tcp","tls":%s},{"type":"trojan","tag":"peer-b","server":"10.0.2.2","server_port":38082,"password":"vento-fixture-only-trojan","network":"tcp","tls":%s}],"route":{"auto_detect_interface":true,"rules":[{"ip_cidr":["10.0.2.2/32"],"port":[38090],"action":"route","outbound":"auto"},{"ip_cidr":["10.0.2.2/32"],"port":[38091],"action":"route","outbound":"peer-b"},{"action":"reject"}],"final":"auto"}}`, tlsJSON, tlsJSON), nil
}

func NewVentoQAMobileTrojanCommandScopedService(options ServiceOptions, caDER []byte) (*StartedService, error) {
	config, err := VentoQAMobileTrojanConfig(caDER)
	if err != nil {
		return nil, err
	}
	return newVentoQAScopedService(options, ventoQAPlan{Version: 1, Digest: sha256.Sum256([]byte(config)), Paths: [][]adapter.VentoTestMember{{{Tag: "auto", Type: "selector"}, {Tag: "peer-a", Type: "trojan"}}}, fixtureTrojan: true})
}
