from pathlib import Path
import subprocess
p=Path('dns/transport/tls.go')
assert subprocess.check_output(['git','hash-object',str(p)],text=True).strip()=='97fa8f7eb2ead774ddfc5f711e2c29b80d7ebf3e'
s=p.read_text()
def replace(old,new):
 global s
 assert s.count(old)==1,old
 s=s.replace(old,new)
replace('type TLSTransport struct {','type TLSTransport struct {\n\tventoQABinding adapter.VentoQADNSBinding\n\tventoQATLS *ventoQATLSConfig')
replace('func (t *TLSTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {','''func (t *TLSTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
 scopedCtx,lease,scoped,err:=t.ventoQABegin(ctx)
 if scoped {if err!=nil{return nil,err};return t.ventoQAExchange(scopedCtx,lease,message)}''')
replace('func (t *TLSTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {','''func (t *TLSTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
 scopedCtx,lease,scoped,err:=t.ventoQABegin(ctx)
 if scoped {if err!=nil{callback(nil,err);return};if message==nil{callback(nil,lease.Finish(adapter.ErrVentoTestSelectionDenied));return};q:=message.Copy();go func(){r,err:=t.ventoQAExchange(scopedCtx,lease,q);callback(r,err)}();return}''')
p.write_text(s)
