from pathlib import Path
import subprocess
p=Path('route/route.go')
s=p.read_text()
old='func (r *Router) PreMatch(metadata adapter.InboundContext, firstPacket []byte) (lxResult adapter.PreMatchResult) { // lx: SPEC 167 — named result'
assert s.count(old)==1
# Scoped QA router must enter scoped normal connection admission rather
# than allowing an independent pre-match native port or DNS dispatch.
s=s.replace(old,old+'''
	if adapter.VentoQAHasScope(r.ctx) {
		if _, err := adapter.VentoQABindIngress(r.ctx, context.Background()); err != nil {
			return adapter.PreMatchResult{Action: adapter.PreMatchDrop}
		}
		switch metadata.Network {
		case N.NetworkTCP, N.NetworkUDP:
			return adapter.PreMatchResult{Action: adapter.PreMatchContinue}
		default:
			return adapter.PreMatchResult{Action: adapter.PreMatchDrop}
		}
	}''')
p.write_text(s)
p=Path('route/dns.go')
assert subprocess.check_output(['git','hash-object',str(p)],text=True).strip()=='aa5dda1ba4a3832145e26b1b890454bace2efbd4'
s=p.read_text()
old='func (r *Router) HijackDNSPacket(ctx context.Context, payload []byte, writer N.PacketWriter, metadata adapter.InboundContext) {'
assert s.count(old)==1
s=s.replace(old,old+'''
	if adapter.VentoQAHasScope(r.ctx) || adapter.VentoQAHasScope(ctx) {
		return
	}''')
p.write_text(s)
