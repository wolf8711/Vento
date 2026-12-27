import socket,ssl,sys,json,time
from pathlib import Path
targets={"doh":("cloudflare-dns.com","1.1.1.1","/dns-query?name=example.com&type=A","application/dns-json"),
"gstatic":("www.gstatic.com","www.gstatic.com","/generate_204","*/*"),"example":("example.com","example.com","/","*/*"),
"cloudflare":("www.cloudflare.com","www.cloudflare.com","/cdn-cgi/trace","*/*"),"google":("www.google.com","www.google.com","/robots.txt","*/*")}
rows={}
try:
    v6=socket.getaddrinfo("example.com",443,socket.AF_INET6,socket.SOCK_STREAM)[0][4][0]
    targets["ipv6_example"]=("example.com",v6,"/","*/*")
except OSError as e:rows["ipv6_example"]={"error":type(e).__name__,"detail":str(e)[:160]}
for key,(host,address,path,accept) in targets.items():
    start=time.monotonic()
    try:
        with socket.create_connection((address,443),5) as raw:
            with ssl.create_default_context().wrap_socket(raw,server_hostname=host) as s:
                s.settimeout(5);s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: {accept}\r\nUser-Agent: Vento-QA-host/1.0\r\nConnection: close\r\n\r\n".encode())
                data=b""
                while b"\r\n\r\n" not in data and len(data)<16384:
                    block=s.recv(2048)
                    if not block:break
                    data+=block
                status=int(data.split(b"\r\n",1)[0].split()[1])
                body=data.partition(b"\r\n\r\n")[2]
                if not body and status!=204:body=s.recv(1024)
                rows[key]={"status":status,"body_bytes":len(body),"ms":round((time.monotonic()-start)*1000)}
    except Exception as e:rows[key]={"error":type(e).__name__,"detail":str(e)[:160]}
Path(sys.argv[1]).write_text(json.dumps(rows,indent=2))
print(json.dumps(rows,indent=2))
