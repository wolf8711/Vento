package libbox

// This entry is compiled only in a dedicated x86_64 emulator QA AAR.
// A fixed daemon-owned config, not an arbitrary JSON plan, is admitted.
import "github.com/sagernet/sing-box/daemon"

func GetVentoQAMobileVLESSConfig() string { return daemon.VentoQAMobileVLESSConfig }

func NewVentoQAMobileVLESSCommandServer(handler CommandServerHandler, platform PlatformInterface) (*CommandServer, error) {
	if handler == nil || platform == nil {
		return nil, errVentoQAMobilePlan
	}
	return newCommandServerVentoQA(handler, platform, daemon.NewVentoQAMobileVLESSCommandScopedService)
}
