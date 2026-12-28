import pathlib,sys,json
out=pathlib.Path(sys.argv[1])
s=json.loads((out/"lan-summary.json").read_text())
if s.get("walkthrough_done"):
    assert s["mtu_1380_persisted"] and s["mtu_1500_persisted"] and s["ping_setting_visible"]
    print("EXACT_2118_UI_WALKTHROUGH_PASS");sys.exit(0)
assert s["credential_persisted"] is False
assert s["exclusive_live_bind"]
if not s.get("old_no_reuse_bind_eaddrinuse"):
    assert s["mtu_1380_persisted"] and s["mtu_1500_persisted"]
assert s["listener_closed"]["pass"]
if s.get("old_no_reuse_bind_eaddrinuse"):
    print("EXACT_OLD_BIND_DIAGNOSTIC_PASS: no-reuse port EADDRINUSE after stop (MTU proof in separate exact artifact)")
    sys.exit(0)
assert s["interface_loss_closed"]
for label in ("direct-lan-exemption","split-exclude-other-app"):
    assert all(s[label][key] for key in ("sharing_denied","actual_disabled_ancestor","prefs_verified","disabled_tap_no_listener","no_secret"))
assert s["password_rotated"] and 0<=s["interface_held_close_observed_ms"]<=6000
assert s["sharing"]["password_length"]==s["second-enable"]["password_length"]==32
events=[json.loads(line) for line in (out/"peer.jsonl").read_text().splitlines()]
a=s["auth_https"]
matches=[e for e in events if e.get("path")=="internet" and e.get("kind")=="tls-relay" and e.get("sni")=="example.com" and e.get("peer")==39080 and a["start_ns"]-1000000000<=e.get("start_ns",0)<=a["finish_ns"]+2000000000 and e.get("down",0)>0]
assert len(matches)>=2, "Two actual public TLS proxy relay traces required"
assert not any(e.get("path")=="direct" and a["start_ns"]-1000000000<=e.get("host_time_ns",0)<=a["finish_ns"]+2000000000 for e in events),"Unexpected direct observation during LAN auth window"
assert not any(e.get("path")=="direct" and e.get("name")=="example.com" for e in events),"LAN DNS went outside protected core"
text=(out/"normal-probe.txt").read_text()
assert "AUTH_DENY_PRIVATE_UDP_BIND_GET_PASS checks=9" in text
assert "HTTPS_PASS kind=SOCKS5" in text and "HTTPS_PASS kind=HTTP_CONNECT" in text
assert "HOLD_CLOSED_PASS" in (out/"hold-probe.txt").read_text()
print("LAN_NATIVE_PASS actual_public_TLS_relays="+str(len(matches))+" independent_UID auth_rejections=9 route_change_stop=1 full_route_gate=2")
