package libbox

import "github.com/sagernet/sing-box/daemon"

func GetVentoQAMobileTrojanConfig(caDER []byte) (string, error) {
	return daemon.VentoQAMobileTrojanConfig(caDER)
}

func NewVentoQAMobileTrojanCommandServer(handler CommandServerHandler, platform PlatformInterface, caDER []byte) (*CommandServer, error) {
	if handler == nil || platform == nil {
		return nil, errVentoQAMobilePlan
	}
	cert := append([]byte(nil), caDER...)
	return newCommandServerVentoQA(handler, platform, func(opts daemon.ServiceOptions) (*daemon.StartedService, error) {
		return daemon.NewVentoQAMobileTrojanCommandScopedService(opts, cert)
	})
}
