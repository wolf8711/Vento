from pathlib import Path
p=Path('route/dns.go')
s=p.read_text()
old='''		if adapter.VentoQAHasScope(r.ctx) || adapter.VentoQAHasScope(ctx) {'''
# Scope grant stays denied by the earlier QA patch. This change only fixes the
# pinned ordinary callback semaphore; scoped TUN hijack remains unavailable.
assert 'if adapter.VentoQAHasScope(r.ctx) || adapter.VentoQAHasScope(ctx)' in s
assert s.count('"net"')==1
s=s.replace('"net"','"net"\n\t"sync"')
old='''		defer r.dnsHijackSem.Release(1)
		// lx:end dns-hijack-async
		r.dns.ExchangeAsync(adapter.WithContext(ctx, &metadata), &message, adapter.DNSQueryOptions{}, func(response *mDNS.Msg, exchangeErr error) {
			if exchangeErr == nil {
				exchangeErr = r.writeDNSPacketResponse(&message, response, writer, destination)
			}
			if exchangeErr != nil && !R.IsRejected(exchangeErr) && !E.IsClosedOrCanceled(exchangeErr) {
				r.logger.ErrorContext(ctx, E.Cause(exchangeErr, "process DNS packet"))
			}
		})'''
new='''		// Hold the permit through the callback AND the response write,
		// not just the asynchronous dispatch call. One callback owns it.
		var complete sync.Once
		// lx:end dns-hijack-async
		r.dns.ExchangeAsync(adapter.WithContext(ctx, &metadata), &message, adapter.DNSQueryOptions{}, func(response *mDNS.Msg, exchangeErr error) {
			complete.Do(func() {
				defer r.dnsHijackSem.Release(1)
				if ctx.Err() != nil || r.ctx.Err() != nil {
					return
				}
				if exchangeErr == nil {
					exchangeErr = r.writeDNSPacketResponse(&message, response, writer, destination)
				}
				if exchangeErr != nil && !R.IsRejected(exchangeErr) && !E.IsClosedOrCanceled(exchangeErr) {
					r.logger.ErrorContext(ctx, E.Cause(exchangeErr, "process DNS packet"))
				}
			})
		})'''
assert s.count(old)==1
p.write_text(s.replace(old,new))
