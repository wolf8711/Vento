from pathlib import Path
import subprocess
p=Path('dns/router.go')
assert subprocess.check_output(['git','hash-object',str(p)],text=True).strip()=='614ed5e0ec724b4e9929bcbd46690b8ca1c3450f'
s=p.read_text()
def add(signature, code):
 global s
 assert s.count(signature)==1,signature
 s=s.replace(signature,signature+'\n'+code)
add('func (r *Router) Exchange(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions) (*mDNS.Msg, error) {',''' if scopedCtx,cleanup,scoped,err:=r.ventoQAPrepareDNS(ctx,message,options);scoped {
  if err!=nil{return nil,err}
  defer cleanup()
  response,err:=options.Transport.Exchange(scopedCtx,message)
  return r.ventoQAFinishDNS(scopedCtx,options.Transport,response,err)
 }''')
add('func (r *Router) ExchangeAsync(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions, callback func(response *mDNS.Msg, err error)) {',''' if scopedCtx,cleanup,scoped,err:=r.ventoQAPrepareDNS(ctx,message,options);scoped {
  if err!=nil {callback(nil,err);return}
  // Begin on the actual transport is synchronous. Do not schedule a
  // second worker or touch shared Router cache/metadata after completion.
  options.Transport.ExchangeAsync(scopedCtx,message,func(response *mDNS.Msg,err error){
   response,err=r.ventoQAFinishDNS(scopedCtx,options.Transport,response,err)
   cleanup()
   callback(response,err)
  })
  return
 }''')
add('func (r *Router) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {',''' if adapter.VentoQAHasScope(r.ctx)||adapter.VentoQAHasScope(ctx)||ventoQABoundTransport(options.Transport){return nil,adapter.ErrVentoTestSelectionDenied}''')
p.write_text(s)
