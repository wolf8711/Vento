#!/usr/bin/env python3
"""Independent headless test of pinned sing-box-lx group behavior, no public probes."""
import argparse, contextlib, json, pathlib, socket, socketserver, subprocess, threading, time
from collections import Counter

class Peer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    def __init__(self, name, delay):
        self.name, self.delay, self.live = name, delay, True
        self.counts = Counter()
        self.lock = threading.Lock()
        super().__init__(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()
    def entry(self, k):
        with self.lock:
            self.counts[k] += 1
    def snapshot(self):
        with self.lock:
            return dict(self.counts)
    def close(self):
        self.shutdown(); self.server_close()
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        p = self.server
        self.request.settimeout(4)
        try:
            if self.rfile.read(1) != b"\x05": return
            n=self.rfile.read(1)[0]; self.rfile.read(n)
            self.wfile.write(b"\x05\x00")
            h=self.rfile.read(4)
            if len(h)!=4 or h[:3]!=b"\x05\x01\x00": return
            atyp=h[3]
            size={1:4,4:16}.get(atyp)
            if atyp==3: size=self.rfile.read(1)[0]
            if size is None: return
            self.rfile.read(size+2)
            if not p.live:
                p.entry("rejected")
                self.wfile.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            self.wfile.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            line=self.rfile.readline(4096)
            if not line: return
            for _ in range(80):
                if self.rfile.readline(4096) in (b"\r\n",b""): break
            if b"/health " in line:
                p.entry("health")
                time.sleep(p.delay)
                if not p.live: return
                self.wfile.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            elif b"/traffic" in line:
                p.entry("traffic")
                body=p.name.encode()
                self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "+str(len(body)).encode()+b"\r\n\r\n"+body)
        except (OSError,IndexError): pass
class Canary(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
    hits=0
class Direct(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.hits += 1
def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0)); return s.getsockname()[1]
def request(inlet,target):
    try:
        with socket.create_connection(("127.0.0.1",inlet),timeout=2) as s:
            s.settimeout(2)
            s.sendall(f"GET http://127.0.0.1:{target}/traffic HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\nConnection: close\r\n\r\n".encode())
            with s.makefile("rb") as f:
                status=f.readline(4096)
                headers={}
                for _ in range(80):
                    row=f.readline(4096)
                    if row in (b"\r\n",b""): break
                    k,_,v=row.partition(b":"); headers[k.lower()]=v.strip()
                if b" 200 " not in status: return None
                n=int(headers.get(b"content-length",b"0"))
                return f.read(n).decode()
    except (OSError,ValueError): return None
def wait_for(predicate,seconds=25):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        if predicate(): return
        time.sleep(.2)
    raise AssertionError("bounded condition failed")
def stable(inlet,target,expected):
    return [request(inlet,target) for _ in range(3)] == [expected]*3
def mode_test(binary, outdir, mode):
    a,b=Peer("A",.16),Peer("B",.02)
    canary=Canary(("127.0.0.1",0),Direct)
    threading.Thread(target=canary.serve_forever,daemon=True).start()
    target=canary.server_address[1]; inlet=port()
    group={"type":"urltest","tag":"proxy","outbounds":["A","B"],"mode":mode,
           "url":f"http://127.0.0.1:{target}/health","interval":"2s","idle_timeout":"1m"}
    if mode=="balancer": group["balancer"]={"pool":2,"sticky_hash":["none"]}
    if mode=="fastest": group["tolerance"]=1
    cfg={"log":{"level":"debug"},"inbounds":[{"type":"mixed","tag":"lab","listen":"127.0.0.1","listen_port":inlet}],
         "outbounds":[group]+[{"type":"socks","tag":p.name,"server":"127.0.0.1","server_port":p.server_address[1],"version":"5"} for p in (a,b)],
         "route":{"final":"proxy"}}
    path=outdir/(mode+".json");path.write_text(json.dumps(cfg))
    result={"mode":mode}
    try:
        subprocess.run([binary,"check","-c",str(path)],check=True,timeout=10)
        with (outdir/(mode+".log")).open("w") as log:
            proc=subprocess.Popen([binary,"run","-c",str(path)],stdout=log,stderr=subprocess.STDOUT)
            try:
                def started():
                    assert proc.poll() is None,"core exited"
                    try:
                        with socket.create_connection(("127.0.0.1",inlet),timeout=.2): return True
                    except OSError: return False
                wait_for(started)
                # The first request establishes access so the group may start checks.
                request(inlet,target)
                wait_for(lambda:a.snapshot().get("health",0)>0 and (mode=="failover" or b.snapshot().get("health",0)>0))
                time.sleep(.5)
                if mode=="balancer":
                    first=[request(inlet,target) for _ in range(12)]
                    assert set(first)=={"A","B"},first
                    result["initial"]=first
                    a.live=False
                    wait_for(lambda:stable(inlet,target,"B"))
                    result["after_A_down"]=[request(inlet,target) for _ in range(6)]
                    assert result["after_A_down"]==["B"]*6
                    a.live=True
                    def both():
                        traffic=[request(inlet,target) for _ in range(8)]
                        return set(traffic)=={"A","B"}
                    wait_for(both,45)
                    result["recovered_both"]=True
                else:
                    preferred="A" if mode=="failover" else "B"
                    first,second=(a,b) if preferred=="A" else (b,a)
                    wait_for(lambda:stable(inlet,target,preferred))
                    result["initial"]=preferred;first.live=False
                    wait_for(lambda:stable(inlet,target,second.name),35)
                    result["after_preferred_down"]=second.name
                    # A recovered priority must become preferred again in failover mode;
                    # fastest selection is also expected to return to the faster peer.
                    first.live=True
                    wait_for(lambda:stable(inlet,target,preferred),45)
                    result["recovered"]=preferred
                a.live=b.live=False
                wait_for(lambda: all(request(inlet,target) is None for _ in range(3)))
                assert canary.hits==0, f"direct instead of proxy: {canary.hits}"
                result["all_down_no_direct"]=True
                result["peer_counts"]={p.name:p.snapshot() for p in (a,b)}
                print(json.dumps(result),flush=True)
            finally:
                proc.terminate()
                try: proc.wait(5)
                except subprocess.TimeoutExpired: proc.kill();proc.wait()
    finally:
        a.close(); b.close(); canary.shutdown(); canary.server_close()
    return result
if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("binary");parser.add_argument("outdir",type=pathlib.Path)
    parser.add_argument("--mode",choices=("failover","fastest","balancer"))
    args=parser.parse_args();args.outdir.mkdir(parents=True,exist_ok=True)
    results=[mode_test(str(pathlib.Path(args.binary).resolve()),args.outdir,mode) for mode in ([args.mode] if args.mode else ("failover","fastest","balancer"))]
    (args.outdir/"summary.json").write_text(json.dumps(results,indent=2))
