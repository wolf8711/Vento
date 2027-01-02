from pathlib import Path
p=Path('route/dns.go')
s=p.read_text()
old='''	if adapter.VentoQAHasScope(r.ctx) || adapter.VentoQAHasScope(ctx) {
		return
	}'''
new='''	if adapter.VentoQAHasScope(r.ctx) || adapter.VentoQAHasScope(ctx) {
		r.ventoQAScopedHijack(ctx, payload, writer, metadata)
		return
	}'''
assert s.count(old)==1
p.write_text(s.replace(old,new))
