import http.server, json, pathlib, sys
root=pathlib.Path(sys.argv[1])
user={"id":"b020a110-e78c-4c64-a819-dfcd29b82ea8"}
def inbound(port, network):
    stream={"network":network}
    if network=="xhttp": stream["xhttpSettings"]={"path":"/fixture","mode":"auto"}
    return {"listen":"127.0.0.1","port":port,"protocol":"vless","settings":{"clients":[user],"decryption":"none"},"streamSettings":stream}
server={"log":{"loglevel":"debug"},"inbounds":[inbound(18443,"tcp"),inbound(18444,"xhttp")],"outbounds":[{"protocol":"freedom","settings":{"redirect":"127.0.0.1:18080","firewall":[{"action":"allow","ip":["127.0.0.1/32"],"network":"tcp","port":"18080"},{"action":"block"}]}}]}
(root/"server.json").write_text(json.dumps(server))
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path!="/check": self.send_error(404); return
        body=b"VENTO_XRAY_FIXTURE_OK"
        self.send_response(200); self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
http.server.ThreadingHTTPServer(("127.0.0.1",18080),Handler).serve_forever()
