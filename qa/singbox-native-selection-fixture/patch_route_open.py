from pathlib import Path
import subprocess
p=Path('route/conn.go')
assert subprocess.check_output(['git','hash-object',str(p)],text=True).strip()=='e9045d7a74ce29aad9b2e75731be28161c17b88a'
s=p.read_text()
def once(old,new):
 global s
 assert s.count(old)==1,(old,s.count(old))
 s=s.replace(old,new)
# Preserve upstream concrete dispatch branches; a separate scope handle owns
# only lifecycle. A cancelled late result is closed before handshake success.
for method,typ in [('NewConnection','net.Conn'),('NewPacketConnection','N.PacketConn')]:
 old=f'func (m *ConnectionManager) {method}(ctx context.Context, this N.Dialer, conn {typ}, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {{\n\tctx = adapter.WithContext(ctx, &metadata)'
 once(old,old+'\n\tctx, qaOpen, qaErr := adapter.VentoQABeginRouteOpen(ctx, this)\n\tif qaErr != nil { N.CloseOnHandshakeFailure(conn, onClose, qaErr); m.logger.ErrorContext(ctx, qaErr); return }')
old='\tdialStage.End(err) // lx: SPEC 139\n\tif err != nil {'
once(old,'\tonClose, err = qaOpen.Finish(ctx, remoteConn, conn, onClose, err)\n'+old)
old='\t\tdialStage.End(err) // lx: SPEC 139\n\t\tif err != nil {'
assert s.count(old)==2
s=s.replace(old,'\t\tonClose, err = qaOpen.Finish(ctx, remoteConn, conn, onClose, err)\n'+old,1)
# second occurrence belongs to non-connected UDP and takes net.PacketConn
index=s.index('\t} else {\n\t\tif parallelDialer, isParallel := this.(dialer.ParallelNetworkDialer); isParallel {\n\t\t\tremotePacketConn, destinationAddress, err =')
part=s[index:];assert part.count(old)==1
s=s[:index]+part.replace(old,'\t\tonClose, err = qaOpen.Finish(ctx, remotePacketConn, conn, onClose, err)\n'+old,1)
# The manager's actual OutboundChain error handling otherwise launches a
# separate unscoped group health check after a scoped attempt has retired.
old='m.deleteURLTestHistoryLx(ctx, metadata.OutboundChain, err)'
assert s.count(old)==3
s=s.replace(old,'if !adapter.VentoQAHasScope(ctx) { '+old+' }')
p.write_text(s)
