from pathlib import Path
import subprocess
p=Path('dns/transport/udp.go')
assert subprocess.check_output(['git','hash-object',str(p)],text=True).strip()=='7f5b13e31a82ad7aa222a1b4e2a83b7ac5fd84fb'
s=p.read_text()
def replace(old,new):
 global s
 assert s.count(old)==1,old
 s=s.replace(old,new)
replace('type UDPTransport struct {','type UDPTransport struct {\n\tventoQABinding adapter.VentoQADNSBinding')
replace('func (t *UDPTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {','''func (t *UDPTransport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
 scopedCtx,lease,scoped,err:=t.ventoQABegin(ctx)
 if scoped {if err!=nil{return nil,err};return t.ventoQAExchange(scopedCtx,lease,message)}''')
replace('func (t *UDPTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {','''func (t *UDPTransport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
 scopedCtx,lease,scoped,err:=t.ventoQABegin(ctx)
 if scoped {if err!=nil{callback(nil,err);return};if message==nil{callback(nil,lease.Finish(adapter.ErrVentoTestSelectionDenied));return};q:=message.Copy();go func(){r,err:=t.ventoQAExchange(scopedCtx,lease,q);callback(r,err)}();return}''')
p.write_text(s)
