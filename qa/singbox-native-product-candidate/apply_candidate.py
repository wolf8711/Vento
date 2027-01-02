from pathlib import Path
import subprocess
# Exact source blobs. No QA routing hooks enter the candidate AAR.
for n,sha in {'dns/transport/tcp.go':'ac6afe1025eb8498520b371901e9dad6b7810bb3','route/dns.go':'aa5dda1ba4a3832145e26b1b890454bace2efbd4'}.items():
 assert subprocess.check_output(['git','hash-object',n],text=True).strip()==sha,n
p=Path('dns/transport/tcp.go');s=p.read_text()
def replace(old,new):
 global s
 assert s.count(old)==1,(old,s.count(old));s=s.replace(old,new)
# DNS PackBuffer may allocate when the supplied length is the compressed
# estimate: it requires the uncompressed size before packing. Preserve the
# returned bytes (not the stale former backing store) and reject oversize.
replace('buffer := buf.NewSize(3 + exMessage.Len())','exMessage.Compress = false\n\tuncompressedLen := exMessage.Len()\n\texMessage.Compress = true\n\tbuffer := buf.NewSize(3 + uncompressedLen)')
replace('binary.BigEndian.PutUint16(lengthBuffer, uint16(len(rawMessage)))','if len(rawMessage) > 65535 { return E.New("DNS TCP message too large") }\n\tif len(rawMessage) > len(buffer.FreeBytes()) { return E.New("DNS TCP encoded message exceeds buffer") }\n\tcopy(buffer.FreeBytes(), rawMessage)\n\tbinary.BigEndian.PutUint16(lengthBuffer, uint16(len(rawMessage)))')
p.write_text(s)

p=Path('route/dns.go')
s=p.read_text()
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
