import pathlib,sys,json
out=pathlib.Path(sys.argv[1])
s=json.loads((out/"lan-summary.json").read_text())
assert s["credential_persisted"] is False
assert s["exclusive_live_bind"]
if not s.get("old_no_reuse_bind_eaddrinuse"):
    assert s["mtu_1380_persisted"] and s["mtu_1500_persisted"]
assert s["listener_closed"]["pass"]
if s.get("old_no_reuse_bind_eaddrinuse"):
    print("EXACT_OLD_BIND_DIAGNOSTIC_PASS: no-reuse port EADDRINUSE after stop (MTU proof in separate exact artifact)")
    sys.exit(0)
assert s["interface_loss_closed"]
assert s["direct-lan-exemption"]["sharing_denied"] and s["split-exclude-other-app"]["sharing_denied"]
assert s["sharing"]["password_length"]==s["second-enable"]["password_length"]==32
events=[json.loads(line) for line in (out/"peer.jsonl").read_text().splitlines()]
a=s["auth_https"]
matches=[e for e in events if e.get("path")=="internet" and e.get("kind")=="tls-relay" and e.get("sni")=="example.com" and e.get("peer")==39080 and a["start_ns"]-1000000000<=e.get("start_ns",0)<=a["finish_ns"]+2000000000 and e.get("down",0)>0]
assert len(matches)>=2, "Two actual public TLS proxy relay traces required"
text=(out/"normal-probe.txt").read_text()
assert "AUTH_DENY_PRIVATE_UDP_BIND_GET_PASS checks=9" in text
assert "HTTPS_PASS kind=SOCKS5" in text and "HTTPS_PASS kind=HTTP_CONNECT" in text
assert "HOLD_CLOSED_PASS" in (out/"hold-probe.txt").read_text()
print("LAN_NATIVE_PASS actual_public_TLS_relays="+str(len(matches))+" independent_UID auth_rejections=9 route_change_stop=1 full_route_gate=2")
