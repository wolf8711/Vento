package daemon

// Disposable fixed emulator-only QA. No provider data or production AAR.
import (
    "context"
    "crypto/sha256"
    "fmt"

    "github.com/sagernet/sing-box/adapter"
    "github.com/sagernet/sing-box/protocol/group"
)

const VentoQAMobileAutoConfig = `{"log":{"level":"warn"},"inbounds":[{"type":"tun","tag":"tun-in","address":["172.19.0.1/30","fdfe:dcba:9876::1/126"],"mtu":1500,"auto_route":true,"strict_route":true,"stack":"gvisor"}],"outbounds":[{"type":"urltest","tag":"auto","outbounds":["peer-b","peer-a","peer-c"],"url":"http://127.0.0.1:38092/health","interval":"60s","idle_timeout":"120s","tolerance":1},{"type":"vless","tag":"peer-a","server":"10.0.2.2","server_port":38081,"uuid":"d0ccef29-07a1-4f4a-9c95-df2bbd6440c1","network":"tcp"},{"type":"vless","tag":"peer-b","server":"10.0.2.2","server_port":38082,"uuid":"d0ccef29-07a1-4f4a-9c95-df2bbd6440c1","network":"tcp"},{"type":"vless","tag":"peer-c","server":"10.0.2.2","server_port":38083,"uuid":"d0ccef29-07a1-4f4a-9c95-df2bbd6440c1","network":"tcp"}],"route":{"auto_detect_interface":true,"rules":[{"ip_cidr":["10.0.2.2/32"],"port":[38090],"action":"route","outbound":"auto"},{"ip_cidr":["10.0.2.2/32"],"port":[38091],"action":"route","outbound":"peer-c"},{"action":"reject"}],"final":"auto"}}`

func NewVentoQAMobileAutoCommandScopedService(options ServiceOptions) (*StartedService, error) {
    return newVentoQAScopedService(options, ventoQAPlan{Version:1, Digest:sha256.Sum256([]byte(VentoQAMobileAutoConfig)),
        Paths:[][]adapter.VentoTestMember{
            {{Tag:"auto",Type:"urltest"},{Tag:"peer-a",Type:"vless"}},
            {{Tag:"auto",Type:"urltest"},{Tag:"peer-b",Type:"vless"}},
        }, fixtureVLESS:true})
}

// The exact fixed configuration is the only service for which these helpers
// are available. They expose no arbitrary destinations, parameters or grants.
func (s *StartedService) ventoQAMobileAutoOwner() bool {
    q:=s.ventoQA
    if q==nil || q.digest!=sha256.Sum256([]byte(VentoQAMobileAutoConfig)) {return false}
    q.mu.Lock()
    defer q.mu.Unlock()
    return q.committed && !q.retired && q.owner.Err()==nil
}

func (s *StartedService) VentoQAMobileAutoStatus() (string,error) {
    if !s.ventoQAMobileAutoOwner() {return "",errVentoQALifecycle}
    s.serviceAccess.RLock()
    defer s.serviceAccess.RUnlock()
    if s.serviceStatus.Status!=ServiceStatus_STARTED || s.instance==nil || !adapter.VentoQAHasScope(s.instance.ctx) {return "",errVentoQALifecycle}
    outbound,ok:=s.instance.outboundManager.Outbound("auto")
    g,groupOK:=outbound.(*group.URLTest)
    if !ok||!groupOK {return "",errVentoQALifecycle}
    selected:=g.Selected("tcp")
    if selected==nil{return "",nil}
    h:=s.instance.urlTestHistoryStorage
    delay:=func(tag string) int { v:=h.LoadURLTestHistory(tag); if v==nil{return -1}; return int(v.Delay) }
    a,b,c:=delay("peer-a"),delay("peer-b"),delay("peer-c")
    return fmt.Sprintf("%s:%t:%t:%t:%d:%d:%d",selected.Tag(),a>=0,b>=0,c>=0,a,b,c),nil
}

func (s *StartedService) VentoQAMobileAutoRecheck() error {
    if !s.ventoQAMobileAutoOwner(){return errVentoQALifecycle}
    _,err:=s.URLTest(context.Background(),&URLTestRequest{OutboundTag:"auto"})
    return err
}
