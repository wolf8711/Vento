package daemon

// Dedicated disposable QA constructor. No production bridge option, no
// provider input, external destination, insecure TLS or arbitrary config.
import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/sagernet/sing-box/adapter"
)

func NewVentoQATrojanCommandScopedService(options ServiceOptions, portA, portB uint16, caDER []byte) (*StartedService, string, error) {
	if portA < 1024 || portB < 1024 || portA == portB || len(caDER) == 0 || len(caDER) > 8192 {
		return nil, "", errVentoQALifecycle
	}
	cert, err := x509.ParseCertificate(caDER)
	if err != nil || !cert.IsCA || cert.VerifyHostname("127.0.0.1") != nil {
		return nil, "", errVentoQALifecycle
	}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	tlsJSON, err := json.Marshal(map[string]any{"enabled": true, "server_name": "127.0.0.1", "certificate": []string{ca}})
	if err != nil {
		return nil, "", err
	}
	config := fmt.Sprintf(`{"log":{"level":"error"},"outbounds":[{"type":"selector","tag":"auto","outbounds":["peer-a","peer-b"],"default":"peer-a"},{"type":"trojan","tag":"peer-a","server":"127.0.0.1","server_port":%d,"password":"vento-fixture-only-trojan","network":"tcp","tls":%s},{"type":"trojan","tag":"peer-b","server":"127.0.0.1","server_port":%d,"password":"vento-fixture-only-trojan","network":"tcp","tls":%s}],"route":{"final":"auto"}}`, portA, tlsJSON, portB, tlsJSON)
	started, err := newVentoQAScopedService(options, ventoQAPlan{Version: 1, Digest: sha256.Sum256([]byte(config)), Paths: [][]adapter.VentoTestMember{{{Tag: "auto", Type: "selector"}, {Tag: "peer-a", Type: "trojan"}}}, fixtureTrojan: true})
	if err != nil {
		return nil, "", err
	}
	return started, config, nil
}
