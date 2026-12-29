"""Isolated test peer: local native inbounds, no external forwarding."""
import collections, http.server, json, pathlib, signal, socket, socketserver, subprocess, sys, threading, time, urllib.parse
CORE=pathlib.Path(sys.argv[1]).resolve(); ROOT=pathlib.Path(sys.argv[2]).resolve()
ROOT.mkdir(parents=True,exist_ok=True)
HOST='fragment.fixture.test'; UUID='123e4567-e89b-12d3-a456-426614174000'; TOKEN='synthetic-token'
PROTOCOLS=('vless','vmess','trojan','http')
def run(*a): subprocess.run(a,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def make_certs():
    run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Vento ephemeral fixture CA',
        '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign',
        '-keyout',ROOT/'ca.key','-out',ROOT/'ca.pem')
    run('openssl','req','-newkey','rsa:2048','-nodes','-subj',f'/CN={HOST}',
        '-keyout',ROOT/'leaf.key','-out',ROOT/'leaf.csr')
    (ROOT/'leaf.ext').write_text(f'subjectAltName=DNS:{HOST}\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n')
    run('openssl','x509','-req','-in',ROOT/'leaf.csr','-CA',ROOT/'ca.pem','-CAkey',ROOT/'ca.key','-CAcreateserial',
        '-days','1','-extfile',ROOT/'leaf.ext','-out',ROOT/'leaf.pem')
    (ROOT/'ca.key').unlink()
def hello_count(data):
    pos=0; payload=b''; n=0
    while pos+5<=len(data):
        if data[pos]!=22 or data[pos+1]!=3:return None
        end=pos+5+int.from_bytes(data[pos+3:pos+5],'big')
        if end>len(data):return None
        payload+=data[pos+5:end]; pos=end; n+=1
        if len(payload)>=4 and len(payload)>=4+int.from_bytes(payload[1:4],'big'):
            return n if payload[0]==1 else None
    return None
class RelayServer(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True
class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        port=self.server.server_address[1]
        try:
            with socket.create_connection(('127.0.0.1',port+100),timeout=4) as upstream:
                self.request.settimeout(12);upstream.settimeout(12)
                def copy(src,dst,observe=False):
                    buf=b'' if observe else None
                    try:
                        while True:
                            data=src.recv(65536)
                            if not data:break
                            if buf is not None:
                                if len(buf)+len(data)>131072:buf=None
                                else:
                                    buf+=data
                                    n=hello_count(buf)
                                    if n is not None:
                                        print(f'PEER_HELLO port={port} records={n}',flush=True);buf=None
                            dst.sendall(data)
                    except OSError:pass
                    finally:
                        try:dst.shutdown(socket.SHUT_WR)
                        except OSError:pass
                worker=threading.Thread(target=copy,args=(upstream,self.request),daemon=True);worker.start()
                copy(self.request,upstream,True);worker.join(timeout=13)
        except OSError:pass
class Oracle(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        preflight=self.path.startswith('/preflight/')
        nonce=self.path.removeprefix('/preflight/' if preflight else '/fixture/')
        if not (preflight or self.path.startswith('/fixture/')) or len(nonce)!=32 or any(c not in '0123456789abcdef' for c in nonce):
            self.send_error(404);return
        payload=('VENTO_TLS_TUN:'+nonce).encode()
        print(('PEER_PREFLIGHT ' if preflight else 'PEER_PAYLOAD ')+nonce,flush=True)
        self.send_response(200);self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)
    def log_message(self,*a):pass
def config():
    inbounds=[]
    for mode in range(2):
        for i,p in enumerate(PROTOCOLS):
            port=18464+mode*4+i
            entry={'type':p,'tag':f'tls-{port}','listen':'127.0.0.1','listen_port':port+100,
                'tls':{'enabled':True,'certificate_path':str(ROOT/'leaf.pem'),'key_path':str(ROOT/'leaf.key')}}
            if p in ('vless','vmess'):entry['users']=[{'uuid':UUID}]
            elif p=='trojan':entry['users']=[{'password':TOKEN}]
            else:entry['users']=[{'username':'synthetic','password':TOKEN}]
            inbounds.append(entry)
    return {'log':{'level':'debug'},'inbounds':inbounds,'outbounds':[{'type':'direct','tag':'local-oracle'}],
      'route':{'rules':[{'ip_cidr':['192.0.2.1/32'],'port':[18080],'network':'tcp','action':'route',
          'outbound':'local-oracle','override_address':'127.0.0.1','override_port':18080}, {'action':'reject'}],
          'final':'local-oracle'}}
def preflight():
    # The same host peer must carry actual protocol payload before Android is
    # tested. Directly address the native listener, not a counted relay.
    for i,p in enumerate(PROTOCOLS):
        port=18600+i; nonce=f'{i+1:032x}'
        outbound={'type':p,'tag':'proxy','server':'127.0.0.1','server_port':18564+i,
          'tls':{'enabled':True,'server_name':HOST,'certificate_path':str(ROOT/'ca.pem')}}
        if p in ('vless','vmess'):outbound['uuid']=UUID
        if p=='vmess':outbound['security']='auto'
        if p=='trojan':outbound['password']=TOKEN
        if p=='http':outbound.update(username='synthetic',password=TOKEN)
        cfg={'log':{'level':'debug'},'inbounds':[{'type':'mixed','tag':'local','listen':'127.0.0.1','listen_port':port}],
          'outbounds':[outbound],'route':{'final':'proxy'}}
        file=ROOT/f'preflight-{p}.json';file.write_text(json.dumps(cfg))
        subprocess.run([CORE,'check','-c',file],check=True)
        with (ROOT/f'preflight-{p}.log').open('w') as log:
            proc=subprocess.Popen([CORE,'run','-c',file],stdout=log,stderr=log)
            try:
                for _ in range(50):
                    if proc.poll() is not None:raise RuntimeError('preflight client failed '+p)
                    try:
                        with socket.create_connection(('127.0.0.1',port),timeout=.1):break
                    except OSError:time.sleep(.1)
                else:raise RuntimeError('preflight client unavailable '+p)
                out=subprocess.check_output(['curl','-fsS','--noproxy','','--proxy',f'http://127.0.0.1:{port}',
                    '--max-time','10',f'http://192.0.2.1:18080/preflight/{nonce}'],text=True)
                assert out=='VENTO_TLS_TUN:'+nonce,(p,out)
                print('PEER_PREFLIGHT_PASS '+p,flush=True)
            finally:proc.terminate();proc.wait(timeout=5)
def main():
    make_certs(); file=ROOT/'peer.json';file.write_text(json.dumps(config()))
    subprocess.run([CORE,'check','-c',file],check=True)
    if '--check-only' in sys.argv:return
    oracle=http.server.ThreadingHTTPServer(('127.0.0.1',18080),Oracle)
    threading.Thread(target=oracle.serve_forever,daemon=True).start()
    servers=[]
    for port in range(18464,18472):
        s=RelayServer(('127.0.0.1',port),Relay);servers.append(s)
        threading.Thread(target=s.serve_forever,daemon=True).start()
    with (ROOT/'native-peer.log').open('w') as log:
        proc=subprocess.Popen([CORE,'run','-c',file],stdout=log,stderr=log)
        try:
            for _ in range(50):
                if proc.poll() is not None:raise RuntimeError('peer failed: '+(ROOT/'native-peer.log').read_text())
                try:
                    with socket.create_connection(('127.0.0.1',18564),timeout=.1):break
                except OSError:time.sleep(.1)
            else:raise RuntimeError('peer unavailable')
            preflight()
            (ROOT/'ready').write_text('ready')
            proc.wait()
        finally:proc.terminate()
if __name__=='__main__':main()
