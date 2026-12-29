import json, socket, socketserver, threading, subprocess, time, pathlib, http.server, sys, ssl
if len(sys.argv) != 3: raise SystemExit('usage: script verified-core output-directory')
CORE=pathlib.Path(sys.argv[1]).resolve(); P=pathlib.Path(sys.argv[2]).resolve(); P.mkdir(parents=True,exist_ok=True)
UUID='123e4567-e89b-12d3-a456-426614174000'; HOST='fragment.fixture.test'; PASS='fixture-only-password'
def free():
 with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
class Origin(http.server.BaseHTTPRequestHandler):
 def do_GET(self):
  self.send_response(200);self.end_headers();self.wfile.write(b'vento-fixture-ok')
 def log_message(self,*a):pass
class S(socketserver.ThreadingTCPServer):allow_reuse_address=True;daemon_threads=True

def start(s):threading.Thread(target=s.serve_forever,daemon=True).start();return s.server_address[1]
def count(buf):
 i=0;hs=b'';n=0
 while i+5<=len(buf):
  l=int.from_bytes(buf[i+3:i+5],'big');end=i+5+l
  if end>len(buf):return None
  if buf[i]!=22:return None
  hs+=buf[i+5:end];n+=1;i=end
  if len(hs)>=4 and len(hs)>=int.from_bytes(hs[1:4],'big')+4:return n if hs[0]==1 else None
 return None

def pipe(a,b,collect=None):
 try:
  while True:
   data=a.recv(65536)
   if not data:break
   if collect is not None and collect['count'] is None:
    collect['data']+=data;collect['count']=count(collect['data'])
   b.sendall(data)
 except OSError:pass
 finally:
  try:b.shutdown(socket.SHUT_WR)
  except OSError:pass

def run(proto,enabled,origin,variant,decoy):
 peer,local=free(),free();observations=[]
 class Relay(socketserver.BaseRequestHandler):
  def handle(self):
   with socket.create_connection(('127.0.0.1',peer),timeout=4) as upstream:
    upstream.settimeout(4);self.request.settimeout(4)
    o={'data':b'','count':None};observations.append(o)
    t=threading.Thread(target=pipe,args=(upstream,self.request),daemon=True);t.start();pipe(self.request,upstream,o);t.join(timeout=5)
 relay=S(('127.0.0.1',0),Relay);rp=start(relay)
 inb={'type':proto,'tag':'in','listen':'127.0.0.1','listen_port':peer,'tls':{'enabled':True,'certificate_path':str(P/'cert.pem'),'key_path':str(P/'key.pem')}}
 out={'type':proto,'tag':'proxy','server':'127.0.0.1','server_port':rp,'tls':{'enabled':True,'server_name':HOST,'certificate_path':str(P/'cert.pem'),'record_fragment':enabled}}
 if proto in ('vmess','vless'):inb['users']=[{'uuid':UUID}];out['uuid']=UUID
 if proto=='vmess':out['security']='auto'
 if proto=='trojan':inb['users']=[{'password':PASS}];out['password']=PASS
 if proto=='http':inb['users']=[{'username':'fixture','password':PASS}];out.update(username='fixture',password=PASS)
 if variant in ('utls','reality','reality_vision','tls_vision'):out['tls']['utls']={'enabled':True,'fingerprint':'chrome'}
 if variant in ('reality','reality_vision'):
  keys=subprocess.check_output([CORE,'generate','reality-keypair'],text=True)
  keys=dict(line.split(': ',1) for line in keys.splitlines() if ': ' in line)
  inb['tls']={'enabled':True,'server_name':HOST,'reality':{'enabled':True,'handshake':{'server':'127.0.0.1','server_port':decoy},'private_key':keys['PrivateKey'],'short_id':['0123456789abcdef']}}
  out['tls']={'enabled':True,'server_name':HOST,'utls':{'enabled':True,'fingerprint':'chrome'},'reality':{'enabled':True,'public_key':keys['PublicKey'],'short_id':'0123456789abcdef'},'record_fragment':enabled}
 if variant in ('reality_vision','tls_vision'):
  inb['users'][0]['flow']='xtls-rprx-vision';out['flow']='xtls-rprx-vision' 
 if variant=='mux':
  inb['multiplex']={'enabled':True};out['multiplex']={'enabled':True,'protocol':'h2mux','max_connections':1}
 if variant in ('ws','grpc','httpupgrade','http'):
  transport={'type':variant}
  if variant=='grpc':transport['service_name']='fixture'
  else:transport['path']='/fixture'
  inb['transport']=dict(transport);out['transport']=dict(transport)
 server={'log':{'level':'warn'},'inbounds':[inb],'outbounds':[{'type':'direct','tag':'direct'}],'route':{'final':'direct'}}
 client={'log':{'level':'warn'},'inbounds':[{'type':'mixed','tag':'local','listen':'127.0.0.1','listen_port':local}],'outbounds':[out],'route':{'final':'proxy'}}
 label=f'{proto}-{variant}-{enabled}';process=[]
 try:
  for role,c,p in [('peer',server,peer),('client',client,local)]:
   fn=P/f'{label}-{role}.json';fn.write_text(json.dumps(c));check=subprocess.run([CORE,'check','-c',fn],capture_output=True,text=True);assert check.returncode==0,check.stderr
   log=open(P/f'{label}-{role}.log','w');proc=subprocess.Popen([CORE,'run','-c',fn],stdout=log,stderr=log);process.append((proc,log));
   for _ in range(50):
    if proc.poll() is not None:raise RuntimeError('core exited')
    try:
     with socket.create_connection(('127.0.0.1',p),timeout=.1):break
    except OSError:time.sleep(.05)
   else:raise RuntimeError('not ready')
  t=time.monotonic();result=subprocess.run(['curl','-fsS','--noproxy','','--proxy',f'http://127.0.0.1:{local}','--max-time','5',f'http://127.0.0.1:{origin}/'],capture_output=True,text=True);ms=round((time.monotonic()-t)*1000)
  counts=[o['count'] for o in observations if o['count'] is not None];assert result.returncode==0 and result.stdout=='vento-fixture-ok',result.stderr;assert len(counts)==1,counts;assert (counts[0]>1 if enabled else counts[0]==1),counts
  print(label, 'HTTP 200', 'TLS records', counts[0], 'ms',ms,flush=True)
 finally:
  for proc,log in reversed(process):proc.terminate();proc.wait(timeout=5);log.close()
  relay.shutdown();relay.server_close()
if __name__=='__main__':
 subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj',f'/CN={HOST}','-addext',f'subjectAltName=DNS:{HOST}','-keyout',str(P/'key.pem'),'-out',str(P/'cert.pem')],check=True,capture_output=True)
 origin=http.server.ThreadingHTTPServer(('127.0.0.1',0),Origin);port=start(origin); failures=[]
 # REALITY's handshake target is a separate local TLS server; no external host.
 decoy_server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Origin)
 context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_3
 context.load_cert_chain(P/'cert.pem',P/'key.pem');context.set_alpn_protocols(['h2','http/1.1'])
 decoy_server.socket=context.wrap_socket(decoy_server.socket,server_side=True);decoy=start(decoy_server)
 cases=[('vless',variant,enabled) for variant in ('reality','reality_vision','tls_vision') for enabled in (False,True)]
 for proto,variant,enabled in cases:
  try:run(proto,enabled,port,variant,decoy)
  except Exception as e: failures.append((proto,variant,enabled)); print(proto,variant,enabled,'FAIL',repr(e),flush=True)
 origin.shutdown(); origin.server_close();decoy_server.shutdown();decoy_server.server_close()
 (P/'key.pem').unlink(missing_ok=True)
 for config in P.glob('*.json'):config.unlink(missing_ok=True)
 if failures: raise SystemExit(f'{len(failures)} of {len(cases)} cases failed')
 print(f'{len(cases)}/{len(cases)} real native proxy payload and record-count checks passed',flush=True)
