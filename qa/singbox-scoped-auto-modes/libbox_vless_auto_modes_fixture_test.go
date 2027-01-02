package libbox

import(
    "fmt"
    "io"
    "net"
    "net/http"
    "net/http/httptest"
    "sync/atomic"
    "testing"
    "time"
    "strings"

    "github.com/sagernet/sing-box/adapter"
    "github.com/sagernet/sing-box/daemon"
    "github.com/sagernet/sing/service"
)

func TestVentoQAVLESSAutoOrderedAndBalanced(t *testing.T) {
    for _,mode:=range []string{"failover","balancer"}{
        t.Run(mode,func(t *testing.T){
            qaCommandSetup(t)
            var healthHits,dataHits,other atomic.Int32
            health:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
                if r.Method!="HEAD" || r.URL.Path!="/health"{other.Add(1);w.WriteHeader(404);return}
                healthHits.Add(1);w.WriteHeader(204)
            }))
            defer health.Close()
            data:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
                if r.Method!="GET"||!strings.HasPrefix(r.URL.Path,"/mode-"){other.Add(1);w.WriteHeader(404);return}
                dataHits.Add(1);fmt.Fprint(w,r.URL.Path)
            }))
            defer data.Close()
            a:=qaAutoSelectionStart(t,health.Listener.Addr().String(),data.Listener.Addr().String(),150*time.Millisecond)
            b:=qaAutoSelectionStart(t,health.Listener.Addr().String(),data.Listener.Addr().String(),0)
            c:=qaAutoSelectionStart(t,health.Listener.Addr().String(),data.Listener.Addr().String(),0)
            var config string
            cmd,err:=newCommandServerVentoQA(qaCommandHandler{},nil,func(opts daemon.ServiceOptions)(*daemon.StartedService,error){
                opts.Context=service.ContextWith[adapter.PlatformInterface](opts.Context,qaCommandRuntimePlatform{&platformInterfaceStub{}})
                var s *daemon.StartedService;var e error
                s,config,e=daemon.NewVentoQAVLESSModeCommandScopedService(opts,mode,a.port(),b.port(),c.port(),uint16(health.Listener.Addr().(*net.TCPAddr).Port))
                return s,e
            })
            if err!=nil{t.Fatal(err)}
            defer cmd.Close()
            if err=cmd.StartOrReloadService(config,nil);err!=nil{t.Fatal(err)}
            wait:=func(label string,cond func()bool){
                t.Helper();deadline:=time.Now().Add(8*time.Second)
                for !cond()&&time.Now().Before(deadline){time.Sleep(20*time.Millisecond)}
                if !cond(){t.Fatalf("%s timeout health A=%d B=%d C=%d",label,a.health.Load(),b.health.Load(),c.accepts.Load())}
            }
            if mode=="failover"{
                wait("first ordered health",func()bool{return healthHits.Load()==1&&a.idle()&&a.health.Load()==1})
            }else{
                wait("balanced startup health",func()bool{return healthHits.Load()==2&&a.idle()&&b.idle()&&a.health.Load()==1&&b.health.Load()==1})
            }
            time.Sleep(100*time.Millisecond)
            transport:=data.Client().Transport.(*http.Transport).Clone()
            transport.DialContext=cmd.dialContext;transport.DisableKeepAlives=true
            defer transport.CloseIdleConnections()
            client:=&http.Client{Transport:transport,Timeout:3*time.Second}
            get:=func(i int){
                t.Helper();path:=fmt.Sprintf("/mode-%s-%02d",mode,i)
                r,e:=client.Get(data.URL+path)
                if e!=nil{t.Fatal(e)}
                defer r.Body.Close()
                got,e:=io.ReadAll(r.Body)
                if e!=nil||r.StatusCode!=200||string(got)!=path{t.Fatalf("bad TLS payload: %d %q %v",r.StatusCode,got,e)}
            }
            if mode=="failover" {
                get(1)
                if a.data.Load()!=1||b.data.Load()!=0||b.health.Load()!=0 {t.Fatalf("ordered priority not maintained: A=%d B=%d Bhealth=%d",a.data.Load(),b.data.Load(),b.health.Load())}
                wait("A TLS drain",a.idle)
                if e:=a.ln.Close();e!=nil{t.Fatal(e)}
                // No explicit health command or second app action. Native
                // ordered F8 must retry this actual new request through B.
                get(2)
                wait("automatic complaint checked B",func()bool{return b.health.Load()>=1&&b.idle()})
                get(3)
                if a.data.Load()!=1||b.data.Load()!=2||dataHits.Load()!=3{t.Fatalf("wrong automatic failover A=%d B=%d data=%d",a.data.Load(),b.data.Load(),dataHits.Load())}
            }else {
                for i:=1;i<=12;i++{get(i)}
                if a.data.Load()!=6||b.data.Load()!=6||dataHits.Load()!=12{t.Fatalf("unbalanced real TLS A=%d B=%d data=%d",a.data.Load(),b.data.Load(),dataHits.Load())}
            }
            if e:=cmd.CloseService();e!=nil{t.Fatal(e)}
            if c.accepts.Load()!=0||other.Load()!=0||a.bad.Load()!=0||b.bad.Load()!=0{t.Fatalf("unexpected peer/socket C=%d other=%d",c.accepts.Load(),other.Load())}
            if mode=="failover"{fmt.Println("VENTO_QA_AUTO_ORDERED_PASS tls_A=1 tls_B=2 automatic=1 denied_accepts=0")}else{fmt.Println("VENTO_QA_AUTO_BALANCER_PASS tls_A=6 tls_B=6 sticky_none=1 denied_accepts=0")}
        })
    }
}
