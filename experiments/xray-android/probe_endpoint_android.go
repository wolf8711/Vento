//go:build android

package libXray

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"

	xinternet "github.com/xtls/xray-core/transport/internet"
)

// ProbeEndpointController receives the numeric resolved remote endpoint and
// descriptor before connect. Install once in a dedicated probe process;
// the caller must deny all endpoints without an active authorized generation.
type ProbeEndpointController interface {
	AdmitProbeEndpoint(network, ip string, port, fd int) bool
}

// RegisterProbeEndpointController does not replace the ordinary VPN controller.
// It uses the same pinned core pre-connect callback but retains its endpoint.
// The core propagates a refusal before using the socket.
func RegisterProbeEndpointController(controller ProbeEndpointController) error {
	if controller == nil {
		return errors.New("probe endpoint controller is nil")
	}
	return xinternet.RegisterDialerController(func(network, address string, conn syscall.RawConn) error {
		switch network {
		case "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6":
		default:
			return errors.New("probe network rejected")
		}
		host, portText, err := net.SplitHostPort(address)
		if err != nil {
			return errors.New("probe endpoint invalid")
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || ip.Zone() != "" {
			return errors.New("probe endpoint must be numeric")
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return errors.New("probe endpoint port invalid")
		}
		admitted := false
		if err := conn.Control(func(fd uintptr) {
			admitted = controller.AdmitProbeEndpoint(network, ip.Unmap().String(), port, int(fd))
		}); err != nil {
			return err
		}
		if !admitted {
			return errors.New("probe endpoint refused")
		}
		return nil
	})
}
