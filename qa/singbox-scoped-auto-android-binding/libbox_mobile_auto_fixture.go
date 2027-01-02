package libbox

// Dedicated disposable x86_64 QA AAR, never shipped.
import "github.com/sagernet/sing-box/daemon"

func GetVentoQAMobileAutoConfig() string {return daemon.VentoQAMobileAutoConfig}

func NewVentoQAMobileAutoCommandServer(handler CommandServerHandler, platform PlatformInterface) (*CommandServer,error) {
    if handler==nil||platform==nil{return nil,errVentoQAMobilePlan}
    return newCommandServerVentoQA(handler,platform,daemon.NewVentoQAMobileAutoCommandScopedService)
}

func (s *CommandServer) VentoQAMobileAutoStatus() (string,error) {
    return s.StartedService.VentoQAMobileAutoStatus()
}

func (s *CommandServer) VentoQAMobileAutoRecheck() error {
    return s.StartedService.VentoQAMobileAutoRecheck()
}
