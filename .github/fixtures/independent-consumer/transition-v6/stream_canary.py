"""Bounded multi-message TCP origins for the established-socket test.

Separate port/events from short-lived fixture. This is not a VPN, and
never forwards traffic. Each accept, complete frame and partial frame is
recorded, including invalid data, so an absence check cannot hide leakage.
"""
import itertools
import socket
import socketserver
import threading
import time
from canary_host import OFFSETS, log, nonce_echo

BASE_PORT = 38104
MAX_FRAMES = 16
DEADLINE = 45
SEQ = itertools.count(1)

class Stream(socketserver.BaseRequestHandler):
    def handle(self):
        srv = self.server
        connection = next(SEQ)
        fields = dict(leaf=srv.leaf, family=srv.family, connection=connection)
        log(srv.event_file, event="stream-accept", **fields)
        started = time.monotonic()
        expiry = started + DEADLINE
        reason = "frame-limit"
        try:
            for i in range(MAX_FRAMES):
                frame = bytearray()
                try:
                    while len(frame) < 33:
                        remaining = expiry - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError()
                        self.request.settimeout(remaining)
                        chunk = self.request.recv(33-len(frame))
                        if not chunk:
                            if frame:
                                log(srv.event_file,event="stream-incomplete",size=len(frame),index=i,**fields)
                            reason = "eof"
                            return
                        frame.extend(chunk)
                except OSError as e:
                    reason = "deadline" if isinstance(e, TimeoutError) else "reset" if isinstance(e, ConnectionResetError) else "io-error"
                    if frame:
                        log(srv.event_file,event="stream-incomplete",size=len(frame),index=i,**fields)
                    return
                log(srv.event_file,event="stream-frame",size=len(frame),index=i,**fields)
                try:
                    nonce,response=nonce_echo(bytes(frame),srv.leaf)
                except ValueError:
                    reason = "invalid-frame"
                    log(srv.event_file,event="stream-invalid",index=i,**fields)
                    return
                log(srv.event_file,event="stream-nonce",nonce=nonce,index=i,**fields)
                self.request.sendall(response)
        except OSError as e:
            reason = "reset" if isinstance(e, (ConnectionResetError, BrokenPipeError)) else "io-error"
            return
        finally:
            log(srv.event_file,event="stream-close",reason=reason,lifetime_ms=round((time.monotonic()-started)*1000),**fields)

class TCP4(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True

class TCP6(TCP4):
    address_family=socket.AF_INET6


def start_streams(event_file):
    servers=[]
    try:
        for family,bind,cls in ((4,"127.0.0.1",TCP4),(6,"::1",TCP6)):
            for leaf, offset in OFFSETS.items():
                srv=cls((bind,BASE_PORT+offset),Stream)
                srv.event_file,srv.leaf,srv.family=event_file,leaf,family
                servers.append(srv)
        for srv in servers:
            threading.Thread(target=srv.serve_forever,daemon=True).start()
        return servers
    except BaseException:
        for srv in servers:
            srv.server_close()
        raise
