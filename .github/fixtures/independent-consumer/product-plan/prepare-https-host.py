"""Generate exact fixed-endpoint HTTPS health peer; all other test forwarding
and canary oracles stay unchanged."""
import sys
from pathlib import Path
src,dst=map(Path,sys.argv[1:])
s=src.read_text()
old='''            if port==38090:
                header(s);time.sleep(.18 if leaf=="A" else .015)
                if up[leaf]:
                    log(event="health",leaf=leaf)
                    respond(s,"204 No Content")
                return'''
new='''            if port==38090:
                # The SOCKS connection serves TLS itself. No plaintext,
                # fallback, arbitrary URL, hostname, or actual external peer.
                try:
                    with self.server.tls.wrap_socket(s,server_side=True) as secure:
                        buf=b""
                        while b"\\r\\n\\r\\n" not in buf and len(buf)<8192:
                            b=secure.recv(1)
                            if not b: raise EOFError()
                            buf+=b
                        lines=buf.decode("ascii").split("\\r\\n")
                        if lines[0]!="HEAD /health HTTP/1.1" or \\
                            sum(h.lower()=="host: 10.0.2.2:38090" for h in lines[1:])!=1:
                            log(event="health-rejected",leaf=leaf,reason="request")
                            return
                        time.sleep(.18 if leaf=="A" else .015)
                        if up[leaf]:
                            respond(secure,"204 No Content")
                            log(event="health-tls",leaf=leaf,method="HEAD",path="/health",
                                host="10.0.2.2:38090",version=secure.version())
                except (OSError, EOFError, ValueError):
                    # Closing during withdrawal is not a successful health test.
                    log(event="health-aborted",leaf=leaf)
                return'''
assert s.count(old)==1
dst.write_text(s.replace(old,new))
