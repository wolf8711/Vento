from pathlib import Path
import subprocess
for n,sha in {'dns/transport/tcp.go':'ac6afe1025eb8498520b371901e9dad6b7810bb3','common/dialer/detour.go':'8bdd6633dc37d1a3951bba3512434bef7834652e','dns/transport/multiplexer.go':'5eebe09e4488c8710002d640d2af5a7bab84a044','dns/transport/multiplexer_test.go':'7e33f1405d47bac4bca157325b55572822c00117'}.items():
 assert subprocess.check_output(['git','hash-object',n],text=True).strip()==sha,n
p=Path('dns/transport/tcp.go');s=p.read_text()
def replace(old,new):
 global s
 assert s.count(old)==1,(old,s.count(old));s=s.replace(old,new)
replace('type TCPTransport struct {','type TCPTransport struct {\n\tventoQABinding adapter.VentoQADNSBinding')
replace('return t.multiplexer.Exchange(ctx, message)','scopedCtx,lease,scoped,err:=t.ventoQABegin(ctx)\n\tif scoped { if err!=nil{return nil,err}; return t.ventoQAExchange(scopedCtx,lease,message) }; return t.multiplexer.Exchange(ctx,message)')
replace('t.multiplexer.ExchangeAsync(ctx, message, callback)','scopedCtx,lease,scoped,err:=t.ventoQABegin(ctx)\n\tif scoped { if err!=nil{callback(nil,err);return}; if message==nil {callback(nil,lease.Finish(adapter.ErrVentoTestSelectionDenied));return}; copyMessage:=message.Copy(); go func(){response,err:=t.ventoQAExchange(scopedCtx,lease,copyMessage);callback(response,err)}();return }; t.multiplexer.ExchangeAsync(ctx,message,callback)')
# DNS PackBuffer may allocate when the supplied length is the compressed
# estimate: it requires the uncompressed size before packing. Preserve the
# returned bytes (not the stale former backing store) and reject oversize.
replace('buffer := buf.NewSize(3 + exMessage.Len())','exMessage.Compress = false\n\tuncompressedLen := exMessage.Len()\n\texMessage.Compress = true\n\tbuffer := buf.NewSize(3 + uncompressedLen)')
replace('binary.BigEndian.PutUint16(lengthBuffer, uint16(len(rawMessage)))','if len(rawMessage) > 65535 { return E.New("DNS TCP message too large") }\n\tif len(rawMessage) > len(buffer.FreeBytes()) { return E.New("DNS TCP encoded message exceeds buffer") }\n\tcopy(buffer.FreeBytes(), rawMessage)\n\tbinary.BigEndian.PutUint16(lengthBuffer, uint16(len(rawMessage)))')
p.write_text(s)
p=Path('common/dialer/detour.go');s=p.read_text()
replace('func (d *DetourDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {','''func (d *DetourDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
 if adapter.VentoQAHasScope(ctx) {
  if d.defaultOutbound || d.detour=="" { return nil,adapter.ErrVentoTestSelectionDenied }
  leaf,ok:=d.outboundManager.Outbound(d.detour);if !ok{return nil,adapter.ErrVentoTestSelectionDenied}
  if err:=adapter.VentoQADNSDetourCheck(ctx,d,d.detour,leaf,network,destination);err!=nil{return nil,err}
  cached,err:=d.Dialer();if err!=nil{return nil,err}
  if cached!=leaf{return nil,adapter.ErrVentoTestSelectionDenied}
  current,ok:=d.outboundManager.Outbound(d.detour);if !ok||!adapter.VentoQAExactDNSLeaf(current,leaf){return nil,adapter.ErrVentoTestSelectionDenied}
  return adapter.VentoQADNSDetourDial(ctx,d,d.detour,leaf,network,destination)
 }''')
replace('func (d *DetourDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {','func (d *DetourDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {\n if adapter.VentoQAHasScope(ctx){return nil,adapter.ErrVentoTestSelectionDenied}')
s += """
func (d *DetourDialer) VentoQADNSExplicitLeaf(leaf adapter.Outbound) bool {
 if !adapter.VentoQAExactDNSLeaf(leaf,leaf) || d.defaultOutbound || d.detour=="" || d.detour!=leaf.Tag(){return false}
 actual,ok:=d.outboundManager.Outbound(d.detour);if !ok||!adapter.VentoQAExactDNSLeaf(actual,leaf){return false}
 cached,err:=d.Dialer();return err==nil&&cached==leaf
}
"""
p.write_text(s)
