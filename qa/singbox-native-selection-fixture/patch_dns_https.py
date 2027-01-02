from pathlib import Path
import subprocess
p=Path('dns/transport/https.go')
assert subprocess.check_output(['git','hash-object',str(p)],text=True).strip()=='0e0adb93c768d34ce6aa2f7c376f587fc914a455'
s=p.read_text()
def replace(old,new):
 global s
 assert s.count(old)==1,old
 s=s.replace(old,new)
replace('type HTTPSTransport struct {','type HTTPSTransport struct {\n\tventoQABinding adapter.VentoQADNSBinding\n\tventoQAHTTPS *ventoQAHTTPSConfig')
replace('func (t *HTTPSTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {','''func (t *HTTPSTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
 scopedCtx,lease,scoped,err:=t.ventoQABegin(ctx)
 if scoped {if err!=nil{return nil,err};return t.ventoQAExchange(scopedCtx,lease,message)}''')
replace('func (t *HTTPSTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {','''func (t *HTTPSTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
 scopedCtx,lease,scoped,err:=t.ventoQABegin(ctx)
 if scoped {if err!=nil{callback(nil,err);return};if message==nil{callback(nil,lease.Finish(adapter.ErrVentoTestSelectionDenied));return};q:=message.Copy();go func(){r,err:=t.ventoQAExchange(scopedCtx,lease,q);callback(r,err)}();return}''')
p.write_text(s)
