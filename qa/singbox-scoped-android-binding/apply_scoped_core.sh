set -euo pipefail
cd pinned-core
test "$(git hash-object adapter/chain_lx.go)" = 'afedb05f9bd3736f4157560efa66ad50380160db'
test "$(git hash-object protocol/group/selector.go)" = 'd762479f3d29ba9dc4bf78ce0db66eb4248987b4'
test "$(git hash-object protocol/group/urltest_ordered_lx.go)" = 'e1cbbe312dfe5a0e1390c722a1e4035b12d11126'
python - <<'PYQA'
from pathlib import Path
p=Path('adapter/chain_lx.go')
text=p.read_text()
old='func ResolveChainLeaf(ctx context.Context, picked Outbound)'
assert text.count(old)==1
p.write_text(text.replace(old,'func resolveChainLeafOriginalVentoQA(ctx context.Context, picked Outbound)'))
PYQA
test "$(git hash-object protocol/group/urltest_rr_heal_lx_test.go)" = '6a95c4b652222153499b66744d1d57c37b42a08c'
test "$(git hash-object protocol/group/urltest_rr_udp_lx_test.go)" = '869e46449074d3eef88577693aee966c2ae3377b'
# Each actual group open (initial and retry) is checked against the
# resolved scope in this disposable fixture. Guard exact file blobs
# before making a narrowly enumerated edit.
python - <<'PYQA'
import subprocess
from pathlib import Path
patches={
  'protocol/group/selector.go': ('d762479f3d29ba9dc4bf78ce0db66eb4248987b4',[
    ('selected.DialContext(leafCtx, network, destination)','adapter.VentoQADial(leafCtx, selected, network, destination)'),
    ('selected.ListenPacket(leafCtx, destination)','adapter.VentoQAListenPacket(leafCtx, selected, destination)')]),
  'protocol/group/urltest.go': ('f9bd630c9cd38bd014e7a0ab46f6956571decc80',[
    ('outbound.DialContext(dialCtx, network, destination)','adapter.VentoQADial(dialCtx, outbound, network, destination)'),
    ('outbound.ListenPacket(dialCtx, destination)','adapter.VentoQAListenPacket(dialCtx, outbound, destination)')]),
  'protocol/group/urltest_ordered_lx.go': ('e1cbbe312dfe5a0e1390c722a1e4035b12d11126',[
    ('dialer.DialContext(leafCtx, network, destination)','adapter.VentoQADial(leafCtx, dialer, network, destination)')]),
  'protocol/group/urltest_penalty_lx.go': ('3419efc1aebb4e1868816d4bdbd8000741ba5334',[
    ('fallbackDialer.DialContext(leafCtx, network, destination)','adapter.VentoQADial(leafCtx, fallbackDialer, network, destination)')]),
  'protocol/group/urltest_rr_heal_lx.go': ('534301446552ce49fc6c514ce2247eec2fc5ae5a',[
    ('dialer.DialContext(ctx, network, destination)','adapter.VentoQADial(ctx, dialer, network, destination)')]),
  'protocol/group/urltest_rr_udp_lx.go': ('aba8f98e7daf88ab93a5713884c8e4566a3b150d',[
    ('dialer.ListenPacket(ctx, destination)','adapter.VentoQAListenPacket(ctx, dialer, destination)')]),
}
total=0
for name,(expected,replacements) in patches.items():
  assert subprocess.check_output(['git','hash-object',name],text=True).strip()==expected
  p=Path(name); s=p.read_text()
  for old,new in replacements:
    assert s.count(old)==1,(name,old,s.count(old))
    s=s.replace(old,new);total+=1
  p.write_text(s)
assert total==8
print('exact group opens patched in disposable QA checkout:',total)
# A real cancellation exposed an unscoped URLTest UDP complaint and
# automatic health probe. Preserve ordinary selection/retry, but a
# cancelled/denied scope is never a provider failure.
p=Path('protocol/group/urltest.go'); s=p.read_text()
old='s.logger.ErrorContext(ctx, err)'
assert s.count(old)==2
s=s.replace(old,'if adapter.VentoQAAdmissionCancelled(ctx, err) { return nil, err }\n\t'+old)
for signature in (
  'func (s *URLTest) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {',
  'func (s *URLTest) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {',
):
  old=signature+'\n\ts.group.Touch()'
  assert s.count(old)==1
  s=s.replace(old,signature+'\n\tif !adapter.VentoQAHasScope(ctx) { s.group.Touch() }')
# Preserve the real group interrupt membership without touching the
# unscoped periodic health scheduler on scoped router attachment.
old='func (s *URLTest) AttachConnection(closer io.Closer) func() {'
assert s.count(old)==1
s=s.replace(old,'func (s *URLTest) VentoQAAttachScopedConnection(closer io.Closer) func() { return s.group.interruptGroup.Add(closer, true) }\n'+old)
p.write_text(s)
p=Path('protocol/group/selector.go'); s=p.read_text()
old='func (s *Selector) AttachConnection(closer io.Closer) func() {'
assert s.count(old)==1
s=s.replace(old,'func (s *Selector) VentoQAAttachScopedConnection(closer io.Closer) func() { return s.interruptGroup.Add(closer, true) }\n'+old)
p.write_text(s)
PYQA
# Isolated router handoff QA; scope the selected chain before either
# connection manager call. Early DNS/inbound-detour branches are not
# certified by this fixture and remain outside its claimed coverage.
test "$(git hash-object route/route.go)" = '72531c342ef581e21dc8e0b91a92cdae795cc385'
test "$(git hash-object route/group_resolve_lx.go)" = '4d4922f54bbd06121325d24edb63984e266e19b1'
test "$(git hash-object route/group_resolve_lx_test.go)" = '850484ca73f8df4fb50181d4d5bc840dd91f8390'
python - <<'PYQA'
from pathlib import Path
p=Path('route/route.go'); s=p.read_text()
for network,release in [('TCP','buf.ReleaseMulti(buffers)'),('UDP','N.ReleaseMultiPacketBuffer(packetBuffers)')]:
  old=f'chain, err := resolveOutboundLx(selectedOutbound, N.Network{network}) // lx: a urltest group picks its node per connection\n\tif err != nil {{\n\t\t{release}\n\t\treturn err\n\t}}'
  new=old+f'\n\tctx, qaOutbound, err := adapter.VentoQABindRoute(ctx, chain)\n\tif err != nil {{\n\t\t{release}\n\t\treturn err\n\t}}'
  assert s.count(old)==1, network
  s=s.replace(old,new)
old='onClose = registerInterrupt(chain, conn, onClose)'
assert s.count(old)==2
s=s.replace(old,'onClose, err = registerInterruptVentoQA(ctx, chain, conn, onClose)\n\tif err != nil { return err }')
old='func registerInterrupt(chain []adapter.Outbound, closer io.Closer, onClose N.CloseHandlerFunc) N.CloseHandlerFunc {'
assert s.count(old)==1
scoped="""func registerInterruptVentoQA(ctx context.Context, chain []adapter.Outbound, closer io.Closer, onClose N.CloseHandlerFunc) (N.CloseHandlerFunc, error) {
    if !adapter.VentoQAHasScope(ctx) { return registerInterrupt(chain, closer, onClose), nil }
    var removers []func()
    for _, outbound := range chain {
        group, ok := outbound.(adapter.OutboundGroup); if !ok { continue }
        remove, err := adapter.VentoQAAttachScopedGroup(ctx, group, closer)
        if err != nil { for _, rollback := range removers { rollback() }; return onClose, err }
        removers=append(removers,remove)
    }
    if len(removers)==0 { return onClose,nil }
    return N.AppendClose(onClose,func(error){for _, remove:=range removers{remove()}}),nil
}
"""
s=s.replace(old,scoped+old)
old='outbound := chain[len(chain)-1]'
assert s.count(old)==2
s=s.replace(old,'outbound := qaOutbound')
for signature in [
  'func (r *Router) routeConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) error {',
  'func (r *Router) routePacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) error {',
]:
  assert s.count(signature)==1
  s=s.replace(signature,signature+'\n\tctx, scopeErr := adapter.VentoQABindIngress(r.ctx, ctx)\n\tif scopeErr != nil { return scopeErr }')
# Explicitly deny the currently unsupported scoped early paths.
# This is not a DNS implementation or a pre-match/TUN/system proof.
for old,extra,count in [
  ('if metadata.InboundDetour != "" {','if err := adapter.VentoQARejectEarlyRoute(ctx); err != nil { return err }',2),
  ('if metadata.InboundType == C.TypeTun && metadata.Protocol == C.ProtocolDNS {','if err := adapter.VentoQARejectEarlyRoute(ctx); err != nil { return err }',2),
  ('case *R.RuleActionHijackDNS:\n\t\t\tfor _, buffer := range slices.Backward(buffers) {','if err := adapter.VentoQARejectEarlyRoute(ctx); err != nil { buf.ReleaseMulti(buffers); return err }',1),
  ('case *R.RuleActionHijackDNS:\n\t\t\treturn r.hijackDNSPacket(ctx, conn, packetBuffers, metadata, onClose)','if err := adapter.VentoQARejectEarlyRoute(ctx); err != nil { N.ReleaseMultiPacketBuffer(packetBuffers); return err }',1),
  ('case *R.RuleActionResolve:\n\t\t\tfatalErr = r.actionResolve(ctx, metadata, action)','if err := adapter.VentoQARejectEarlyRoute(ctx); err != nil { fatalErr = err; return }',1),
]:
  assert s.count(old)==count, (old,s.count(old))
  lines=old.split('\n')
  if len(lines)==1:
    new=old+'\n\t\t'+extra
  else:
    new=lines[0]+'\n\t\t\t'+extra+'\n'+'\n'.join(lines[1:])
  s=s.replace(old,new)
p.write_text(s)
PYQA
python ../qa/singbox-native-selection-fixture/patch_route_open.py
python ../qa/singbox-native-selection-fixture/patch_prematch.py
cp ../qa/singbox-native-selection-fixture/admission.go adapter/vento_qa_selection.go
cp ../qa/singbox-native-selection-fixture/dns_admission.go adapter/vento_qa_dns_admission.go
python ../qa/singbox-native-selection-fixture/patch_dns_tcp.py
cp ../qa/singbox-native-selection-fixture/dns_tcp.go dns/transport/vento_qa_dns_tcp.go
python ../qa/singbox-native-selection-fixture/patch_daemon.py
cp ../qa/singbox-native-selection-fixture/daemon_lifecycle.go daemon/vento_qa_lifecycle.go
python ../qa/singbox-native-selection-fixture/patch_dns_router.py
cp ../qa/singbox-native-selection-fixture/dns_router.go dns/vento_qa_dns_router.go
python ../qa/singbox-native-selection-fixture/patch_dns_udp.py
cp ../qa/singbox-native-selection-fixture/dns_udp.go dns/transport/vento_qa_dns_udp.go
python ../qa/singbox-native-selection-fixture/patch_dns_https.py
cp ../qa/singbox-native-selection-fixture/dns_https.go dns/transport/vento_qa_dns_https.go
python ../qa/singbox-native-selection-fixture/patch_dns_tls.py
cp ../qa/singbox-native-selection-fixture/dns_tls.go dns/transport/vento_qa_dns_tls.go
python ../qa/singbox-native-selection-fixture/patch_dns_hijack_capacity.py
cp ../qa/singbox-native-selection-fixture/dns_scoped_hijack.go route/vento_qa_dns_scoped_hijack.go
python ../qa/singbox-native-selection-fixture/patch_dns_scoped_hijack.py
python ../qa/singbox-native-selection-fixture/patch_libbox_bridge.py
cp ../qa/singbox-native-selection-fixture/daemon_bridge.go daemon/vento_qa_command_bridge.go
cp ../qa/singbox-native-selection-fixture/libbox_mobile_bridge.go experimental/libbox/vento_qa_mobile_bridge.go
git diff --check
git diff --binary > ../evidence/scoped-core.patch
git status --short > ../evidence/scoped-core-files.txt
find adapter daemon dns experimental/libbox route -name "vento_qa*.go" -type f -print0 | sort -z | xargs -0 sha256sum > ../evidence/qa-added-source-sha256.txt
