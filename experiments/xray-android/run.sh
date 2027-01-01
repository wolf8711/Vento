#!/usr/bin/env bash
set -euo pipefail
LAB=/tmp/xray-lab
PHYSICAL_DNS_TEST="${PHYSICAL_DNS_TEST:-0}"
if [[ "$PHYSICAL_DNS_TEST" = 1 ]]; then
  grep -Fx PHYSICAL_DNS_READY "$LAB/physical-dns.log"
fi
python3 experiments/xray-android/fixture.py "$LAB" > "$LAB/http.log" 2>&1 &
HTTP_PID=$!
trap 'kill "$HTTP_PID" 2>/dev/null || true; if [[ -n "${XRAY_PID:-}" ]]; then kill "$XRAY_PID" 2>/dev/null || true; fi' EXIT
for n in {1..20}; do [[ -s "$LAB/server.json" ]] && break; sleep 1; done
mapfile -t PARAMS < "$LAB/client-params.txt"
"$LAB/libxray-linux-x64/xray" run -config "$LAB/server.json" -set-dns=false > "$LAB/server.log" 2>&1 &
XRAY_PID=$!
sleep 2
kill -0 "$XRAY_PID"
curl -fsS http://127.0.0.1:18080/check | grep -Fx VENTO_XRAY_FIXTURE_OK
# This local fixture expects one stable underlying transport. Android's validation
# can otherwise move an emulator from Wi-Fi to cellular after the intentionally
# failing first AUTO candidate. The real app must stop on that change.
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
adb shell svc wifi enable
adb shell svc data disable
sleep 3

# A missing physical positive control invalidates native traffic results; do not
# treat it as a product routing failure. Retry only the disposable emulator network.
check_peer(){ printf 'GET /check HTTP/1.0\r\nHost: fixture.test\r\n\r\n' | timeout 6 adb shell 'toybox nc -w 3 10.0.2.2 18080' | grep -F VENTO_XRAY_FIXTURE_OK; }
for attempt in {1..10};do if check_peer;then echo PHYSICAL_PEER_READY_WIFI;break;fi;sleep 1;done
if ! check_peer;then
  # The AOSP/Google emulator has occasionally booted with Wi-Fi not routed to
  # its host alias. Keep a single confirmed local transport for the general
  # suite, and test Wi-Fi/cellular independently below.
  adb shell svc data enable
  adb shell svc wifi disable
  for attempt in {1..10};do if check_peer;then echo PHYSICAL_PEER_READY_CELLULAR;break;fi;sleep 1;done
fi
if ! check_peer;then echo PHYSICAL_PEER_UNAVAILABLE;exit 1;fi

# Test actual version upgrade of synthetic data BEFORE ordinary runtime tests.
bash experiments/xray-android/qa/side-by-side-run.sh
adb install -r experiments/xray-android/app/build/outputs/apk/debug/app-debug.apk
adb shell cmd appops set org.vento.xraylab.safety ACTIVATE_VPN allow
adb logcat -c
set +e
timeout 300 adb shell am instrument -w -r -e realityKey "${PARAMS[0]}" -e certPin "${PARAMS[1]}" -e probeCertDer "$(openssl x509 -in "$LAB/tls-cert.pem" -outform DER | base64 -w0)" org.vento.xraylab.safety/org.vento.xraylab.LabInstrumentation | tee "$LAB/instrumentation.log"
rc=${PIPESTATUS[0]}
adb logcat -d > "$LAB/android.log"
set -e
test "$rc" = 0
grep -F 'FAILURES=0' "$LAB/instrumentation.log"
grep -F 'PASS Actual VPN TUN + VLESS/TCP + HTTP fixture' "$LAB/instrumentation.log"
grep -F 'PASS VLESS XHTTP SOCKS traffic and stop' "$LAB/instrumentation.log"
grep -F 'PASS VLESS TCP REALITY traffic' "$LAB/instrumentation.log"
grep -F 'PASS VLESS XHTTP REALITY traffic' "$LAB/instrumentation.log"
grep -F 'PASS VLESS XHTTP TLS pinned traffic' "$LAB/instrumentation.log"
grep -F 'PASS Hysteria2 QUIC TLS pinned traffic' "$LAB/instrumentation.log"
for name in 'Actual VPN TUN + VLESS/XHTTP' 'Actual VPN TUN + VLESS/TCP/REALITY' 'Actual VPN TUN + VLESS/XHTTP/REALITY' 'Actual VPN TUN + VLESS/XHTTP/TLS' 'Actual VPN TUN + Hysteria2/QUIC/TLS' 'VPN restart after switching transports'; do
  grep -Fx "PASS $name" "$LAB/instrumentation.log"
done
grep -Fx 'PASS TUN IPv6 HTTP fixture' "$LAB/instrumentation.log"
grep -Fx 'PASS Android VPN DNS resolution' "$LAB/instrumentation.log"
grep -Fx 'PASS Dual-stack VPN lifecycle' "$LAB/instrumentation.log"
grep -F "DNS b'vento-fixture.test' 1 answered True" "$LAB/http.log"
# End the lab's Go process before running the real Activity and VPN service.
adb shell am force-stop org.vento.xraylab.safety
adb shell cmd appops set org.vento.xraylab.safety ACTIVATE_VPN allow
adb logcat -c
set +e
timeout 1200 adb shell am instrument -w -r -e realityKey "${PARAMS[0]}" -e certPin "${PARAMS[1]}" -e physicalDns "$([[ "$PHYSICAL_DNS_TEST" = 1 ]] && echo true || echo false)" -e certDer "$(openssl x509 -in "$LAB/tls-cert.pem" -outform DER | base64 -w0)" org.vento.xraylab.safety/org.vento.xraylab.UserAppInstrumentation | tee "$LAB/user-app.log"
rc=${PIPESTATUS[0]}
adb logcat -d > "$LAB/user-android.log"
set -e
test "$rc" = 0
grep -Fx 'APP_FAILURES=0' "$LAB/user-app.log"
test "$(grep -c '^PASS ' "$LAB/instrumentation.log")" = 24
grep -Fx 'PASS Native lease exclusive and stale close harmless' "$LAB/instrumentation.log"
grep -Fx 'PASS Isolated authenticated HTTPS GET HEAD with strict certificates and cancellation' "$LAB/instrumentation.log"
grep -E '^NATIVE_PROBE_ENDPOINT_BINDING_PASS allowed=[1-9][0-9]* denied=[1-9][0-9]*$' "$LAB/instrumentation.log"
python3 - "$LAB/http.log" "$LAB/server.log" "$PHYSICAL_DNS_TEST" <<'PROBE_WITNESS'
import sys
http=open(sys.argv[1]).read().splitlines(); peer=open(sys.argv[2]).read().splitlines()
named=2 if sys.argv[3]=='1' else 0
for method,path,count in [('GET','/probe-get',2),('HEAD','/probe-head',2),('GET','/probe-status',1),('GET','/probe-redirect',1),('GET','/probe-remote-get',17+2*named),('HEAD','/probe-remote-head',15+named)]:
    n=sum(f'"{method} {path} HTTP/1.1"' in l for l in http)
    assert n==count,(method,path,n,count)
assert sum('REMOTE_PROBE_HOLD_RECEIVED' in l for l in http)==1,'missing or repeated held peer request'
assert not any('/probe-forbidden' in l for l in http),'unexpected payload or followed redirect'
assert sum('accepted tcp:198.18.0.1:18456' in l for l in peer)>=6, 'missing controlled Xray accepted routes'
for transport in ('ws','grpc','httpupgrade','xhttp-h2','xhttp-h1'):
    n=sum('accepted tcp:198.18.0.1:18456' in l and f'[probe-transport-{transport} -> https-fixture]' in l for l in peer)
    assert n==2,(transport,n)
print('PROBE_WITNESS_PASS exact GET/HEAD/status/redirect and no forbidden request',flush=True)
PROBE_WITNESS
grep -Fx 'PASS Provider AWG inventory and inert routing entries' "$LAB/instrumentation.log"
test "$(grep -c '^PASS ' "$LAB/user-app.log")" = 64
if [[ "$PHYSICAL_DNS_TEST" = 1 ]]; then
  grep -Fx 'PING_EXPLICIT_STOP_PASS tcp=1 invalidation=1 https=1 no_fabricated=1' "$LAB/user-app.log"
else
  grep -Fx 'PING_EXPLICIT_STOP_PASS tcp=1 invalidation=1 https=0 no_fabricated=1' "$LAB/user-app.log"
fi
grep -E '^PING_TIMING_UI_PASS deferred=1 cancel=1 persisted=1 stale=1 tcp_ms=[0-9]+ https=1 budget=60000$' "$LAB/user-app.log"
grep -Fx 'AUTO_TLS_RETRY_PASS exact_route=1 recovered=1 non204=1 untrusted_blocked=1 connection_closed=1' "$LAB/user-app.log"
test "$(grep -Fc 'HEALTH_TLS_ACCEPT port=19517' "$LAB/http.log")" = 2
test "$(grep -Fc 'HEALTH_TLS_FIRST_CLIENT_HELLO' "$LAB/http.log")" = 1
test "$(grep -Fc 'HEALTH_TLS_HTTP port=19517 attempt=2 code=204' "$LAB/http.log")" = 1
test "$(grep -Fc 'HEALTH_TLS_ACCEPT port=19518' "$LAB/http.log")" = 1
test "$(grep -Fc 'HEALTH_TLS_HTTP port=19518 attempt=1 code=503' "$LAB/http.log")" = 1
test "$(grep -Fc 'HEALTH_TLS_ACCEPT port=19519' "$LAB/http.log")" = 1
test "$(grep -Fc 'HEALTH_TLS_UNTRUSTED_REJECTED' "$LAB/http.log")" = 1
if grep -F 'HEALTH_TLS_HTTP port=19519' "$LAB/http.log"; then exit 1; fi
for port in 19517 19518 19519; do
  expected=1; if [ "$port" = 19517 ]; then expected=2; fi
  test "$(grep -Fc "accepted tcp:198.18.0.1:$port" "$LAB/server.log")" = "$expected"
done
grep -Fx 'CLASH_FIXED_SELECT_TUN_PASS groups=3 unavailable=7 pending=1 exact=2 dead_blocked=1' "$LAB/user-app.log"
grep -Fx 'CLASH_MULTI_SELECT_TUN_PASS cancel=1 exact=2 persisted=2 reopened=2 reorder=2 changed_pending=2' "$LAB/user-app.log"
for peer in a b; do
  expected=3; if [ "$peer" = b ]; then expected=5; fi
  test "$(grep -Fc "[clash-select-$peer -> http-fixture]" "$LAB/server.log")" = "$expected"
  test "$(grep -Fc "GET /clash-multi-$peer HTTP/1.0" "$LAB/http.log")" = 1
  test "$(grep -Fc "GET /clash-select-$peer HTTP/1.0" "$LAB/http.log")" = 2
done
grep -Fx 'SINGBOX_SELECTOR_TUN_PASS fixed=1 exact=2 udp=3 pending=1 cancel=1 persisted=2 reopened=2 reorder=2 changed_pending=2 unavailable=10 wrong_credential_blocked=1' "$LAB/user-app.log"
if grep -F "GET /sing-select-denied HTTP/" "$LAB/http.log"; then exit 1; fi
test "$(grep -Fc '[sing-select-a -> http-fixture]' "$LAB/server.log")" = 2
test "$(grep -Fc '[sing-select-b -> http-fixture]' "$LAB/server.log")" = 1
for path in fixed a b; do test "$(grep -Fc "GET /sing-select-$path HTTP/1.0" "$LAB/http.log")" = 1; done
test "$(grep -Fc '[sing-select-a -> dns-fixture]' "$LAB/server.log")" -ge 2
test "$(grep -Fc '[sing-select-b -> dns-fixture]' "$LAB/server.log")" -ge 1
for path in fixed a b; do test "$(grep -Fc "DNS b'sing-selector-$path.test' 1 answered True transport UDP" "$LAB/http.log")" = 1; done
grep -Fx 'CLASH_SELECTOR_LIVE_REFRESH_PASS exact_reorder=1 changed_pending=1 session_stable=1 no_fallback=1' "$LAB/user-app.log"
test "$(grep -Fc 'CLASH_CHOICE_SUBSCRIPTION route=DIRECT request=1' "$LAB/http.log")" = 1
test "$(grep -Fc 'CLASH_CHOICE_SUBSCRIPTION route=VPN request=1' "$LAB/http.log")" = 1
test "$(grep -Fc 'CLASH_CHOICE_SUBSCRIPTION route=VPN request=2' "$LAB/http.log")" = 1
test "$(grep -Fc 'CLASH_CHOICE_SUBSCRIPTION route=' "$LAB/http.log")" = 3
test "$(grep -Fc '[clash-select-b -> active-sub-fixture]' "$LAB/server.log")" = 2
for path in b1 b2; do test "$(grep -Fc "GET /clash-refresh-$path HTTP/1.0" "$LAB/http.log")" = 1; done
if grep -F 'GET /clash-select-dead HTTP/' "$LAB/http.log"; then exit 1; fi
grep -Fx 'PASS Measured traffic config and generation-safe rates' "$LAB/user-app.log"
grep -Fx 'TUN_TRAFFIC_UI_PASS active=1 stopped_unavailable=1' "$LAB/user-app.log"
grep -Fx 'PASS Opt-in measured traffic history intervals' "$LAB/user-app.log"
grep -Fx 'TUN_TRAFFIC_HISTORY_PASS background=1 payload=1 retired=1 cleared=1' "$LAB/user-app.log"
grep -Fx 'TUN_TRAFFIC_HISTORY_UI_PASS manual_stop=1 cleared=1' "$LAB/user-app.log"
grep -Fx 'TUN_TRAFFIC_ARCHIVE_PASS explicit=1 exact=1 reopened=1 tamper_blocked=1 deleted=1' "$LAB/user-app.log"
grep -Fx 'PASS Expiry timestamp boundaries and lead policy' "$LAB/user-app.log"
grep -Fx 'PASS Scheduled refresh policy preserves source and complete rows' "$LAB/user-app.log"
grep -Fx 'PASS Scheduled refresh timing is conservative across all intervals' "$LAB/user-app.log"
grep -Fx 'PASS Refresh ownership rejects retired requests and stale finalizers' "$LAB/user-app.log"
grep -Fx 'PASS Scheduled refresh transfers only through verified TUN and retires held request' "$LAB/user-app.log"
grep -Fx 'SCHEDULED_REFRESH_ROUTE_PASS complete=1 cooldown=1 partial_preserved=1 denial_preserved=1 held_retired=1 no_route=1' "$LAB/user-app.log"
grep -Fx 'PASS Framework scheduled refresh opt-in, exact selection and disabling a held job' "$LAB/user-app.log"
grep -Fx 'SCHEDULED_JOB_ROUTE_PASS no_route=1 updated=1 selected_identity=1 disable_held=1' "$LAB/user-app.log"
for mode in success partial denied hold job job-hold; do
  test "$(grep -c "^SCHEDULED_SUBSCRIPTION route=VPN mode=$mode$" "$LAB/http.log")" = 1
done
if grep -F 'SCHEDULED_SUBSCRIPTION route=DIRECT' "$LAB/http.log"; then exit 1; fi

grep -Fx 'STALE_CATALOG_WRITE_REJECTED_AND_ACTIVITY_RELOADED_PASS' "$LAB/user-app.log"
grep -Fx 'PRIVATE_PROCESS_OWNER_TUN_WITNESS_PASS' "$LAB/user-app.log"
grep -Fx 'MAIN_PROBE_AUTHORITY_VPN_START_PASS' "$LAB/user-app.log"
grep -Fx 'PRIVATE_PROBE_NETWORK_CAPTURE_PASS' "$LAB/user-app.log"
grep -Fx 'HTTPS_UI_METHOD_ROW_CACHE_PASS' "$LAB/user-app.log"
grep -Fx 'HTTPS_UI_METHOD_REOPEN_PASS' "$LAB/user-app.log"
grep -Fx 'PRIVATE_PROBE_HTTPS_GET_HEAD_PASS' "$LAB/user-app.log"
if [[ "$PHYSICAL_DNS_TEST" = 1 ]]; then
    grep -Fx 'PRIVATE_PROBE_PHYSICAL_DNS_PASS GET HEAD NXDOMAIN REVOKE' "$LAB/user-app.log"
    test "$(grep -c '^PHYSICAL_DNS probe-remote 1 ANSWER$' "$LAB/physical-dns.log")" -ge 4
    grep -Fx 'PHYSICAL_DNS probe-missing 1 ANSWER' "$LAB/physical-dns.log"
    grep -Fx 'PHYSICAL_DNS probe-hold 1 HOLD' "$LAB/physical-dns.log"
fi
for protocol in VLESS VLESS-REALITY VMess Trojan Shadowsocks Shadowsocks-2022 SOCKS5 HTTP HTTPS VLESS-WS-TLS VLESS-gRPC-TLS VLESS-HTTPUpgrade-TLS VLESS-XHTTP-H2 VLESS-XHTTP-H1; do
    grep -Fx "PRIVATE_PROBE_PROTOCOL_PASS $protocol GET HEAD" "$LAB/user-app.log"
done
for control in SOCKS5-AUTH HTTP-AUTH HTTPS-PIN VLESS-WS-PIN VLESS-gRPC-PIN VLESS-HTTPUpgrade-PIN VLESS-XHTTP-H2-PIN VLESS-XHTTP-H1-PIN; do
    grep -Fx "PRIVATE_PROBE_REJECT_PASS $control" "$LAB/user-app.log"
done
grep -Fx 'PRIVATE_PROBE_HTTPS_VPN_REVOCATION_PASS' "$LAB/user-app.log"
grep -Fx 'PING_DNS_CANCELLATION_PASS' "$LAB/user-app.log"
grep -Fx 'PASS Private probe process excludes actual VPN and stale token cannot release successor' "$LAB/user-app.log"
grep -Fx 'NATIVE_OWNER_TUN_WITNESS_PASS' "$LAB/user-app.log"
grep -Fx 'PASS Native ownership refuses competing VPN start and permits next exact TUN' "$LAB/user-app.log"
grep -Fx 'PASS Provider sorting UI, stable source row IDs and encrypted local override' "$LAB/user-app.log"
grep -Fx 'PASS Authenticated simple proxies import and real TUN traffic' "$LAB/user-app.log"
grep -Fx 'PASS TLS fragment preference exact scope, protected TUN and peer payload' "$LAB/user-app.log"
grep -Fx 'PASS TLS fragment VLESS Chrome and transport matrix with pinned peer' "$LAB/user-app.log"
grep -Fx 'PASS TLS fragment VLESS explicit XHTTP mode and ALPN matrix with pinned peer' "$LAB/user-app.log"
grep -Fx 'PASS TLS fragment VLESS Vision and REALITY matrix with exact inner TLS payload' "$LAB/user-app.log"
python3 - "$LAB/http.log" "$LAB/server.log" "$LAB/user-app.log" <<'FRAGMENT_WITNESS'
import re,sys
from collections import defaultdict
records=defaultdict(list)
for line in open(sys.argv[1]):
    m=re.fullmatch(r"FRAGMENT_CLIENT_HELLO port=(\d+) records=(\d+)\s*",line)
    if m:records[int(m[1])].append(int(m[2]))
for port in range(18464,18473):
    values=records[port]
    assert values,("missing peer ClientHello",port)
    # Both positive and negative certificate handshakes must independently
    # show the native setting; OFF remains a single ClientHello record.
    assert all(v==1 if port<18468 else v==2 for v in values),(port,values)
    print("FRAGMENT_WIRE_PASS",port,values,flush=True)
server=open(sys.argv[2]).read()
app=open(sys.argv[3]).read()
assert sum('"GET /vision-payload HTTP/1.0" 200' in line for line in open(sys.argv[1]))==8,"missing independent inner TLS payload witness"
for port in list(range(18500,18521))+list(range(18800,18842))+list(range(19000,19036))+list(range(19200,19212)):
    mode=(port-18500)//7 if port<18800 else (port-18800)//14 if port<19000 else (port-19000)//12 if port<19200 else (port-19200)//4
    values=records[port]
    assert values,(port,"no independent ClientHello")
    assert all(v==1 if mode==0 else v==2 for v in values),(port,values)
    assert app.count(f"FRAGMENT_TRANSPORT_PASS port={port} mode={mode}")==1,(port,"runtime case")
    if port>=19200:
        assert app.count(f"FRAGMENT_VISION_PAYLOAD_PASS port={port}\n")==int(mode!=2),(port,"inner TLS payload")
        assert app.count(f"TUN_TRAFFIC_PAYLOAD_PASS port={port} measured=1\n")==int(mode!=2),(port,"native TUN measured payload")
    # Independent Xray acceptance witness includes the isolated inbound tag
    # and final target route; pin failures must never reach either target.
    for route in ("http-fixture","https-fixture"):
        target=re.search(r"\[fragment-transport-"+str(port)+r"\s*->\s*"+route+r"\]",server)
        assert bool(target)==(mode!=2),(port,route,"payload mismatch")
    print("FRAGMENT_TRANSPORT_WIRE_PASS",port,values,flush=True)
FRAGMENT_WITNESS

grep -Fx 'SIMPLE_CONNECT_AUTH_OK 18462' "$LAB/http.log"
grep -Fx 'SIMPLE_CONNECT_AUTH_OK 18463' "$LAB/http.log"
grep -Fx 'SIMPLE_CONNECT_AUTH_REJECT' "$LAB/http.log"
grep -Fx "PASS Provider publication subtitles and logical-row retention" "$LAB/user-app.log"
grep -Fx "PASS Dead valid manual profile starts TUN without verified internet and rejects lease" "$LAB/user-app.log"
grep -Fx "PASS Manual HTTPS HEAD via the exact VPN" "$LAB/user-app.log"
grep -Fx 'PASS Sanitized skip reasons for mixed provider response and limit reporting' "$LAB/user-app.log"
grep -Fx 'PASS Open real test application and import two profiles' "$LAB/user-app.log"
grep -Fx 'PASS Connect via UI full IPv4 and IPv6 TUN VLESS/TCP' "$LAB/user-app.log"
grep -Fx 'PASS Switch via UI to FULL TUN XHTTP REALITY and disconnect' "$LAB/user-app.log"
grep -Fx 'PASS HTTPS result belongs to current VPN session and delayed old check cannot block or overwrite it' "$LAB/user-app.log"

grep -Fx 'PASS Import eleven extended protocol profiles in real Activity' "$LAB/user-app.log"
for name in 'VLESS XHTTP' 'VLESS TCP REALITY' 'VLESS XHTTP TLS' 'Hysteria2 QUIC TLS' 'VLESS WebSocket TLS' 'VLESS gRPC TLS' 'VMess TCP' 'Trojan TLS' 'Shadowsocks AEAD' 'Shadowsocks 2022' 'VLESS HTTPUpgrade TLS'; do
  grep -Fx "PASS UI TUN $name" "$LAB/user-app.log"
done
grep -Fx 'PASS Repeat TCP REALITY after all protocol switches' "$LAB/user-app.log"
grep -Fx 'PASS Repeat XHTTP REALITY after all protocol switches' "$LAB/user-app.log"

grep -Fx 'PASS Real HTTPS subscriptions, stable HWID, denial and format fallback' "$LAB/user-app.log"
grep -Fx "ACTIVE_SUBSCRIPTION_VPN_ROUTE_PASS session-stable; disconnect cancelled; snapshot preserved" "$LAB/user-app.log"
test "$(grep -c '^ACTIVE_SUBSCRIPTION route=DIRECT ' "$LAB/http.log")" = 1
test "$(grep -c '^ACTIVE_SUBSCRIPTION route=VPN ' "$LAB/http.log")" = 2
grep -Fx 'PASS Legacy selection migrates once and stale snapshot cannot select another row' "$LAB/user-app.log"
grep -Fx 'LEGACY_SELECTION_MIGRATION_PASS migrated=1 stale_rejected=1 explicit_reselect=1' "$LAB/user-app.log"
grep -Fx 'PASS Encrypted groups restore after Activity recreation' "$LAB/user-app.log"
grep -Fx 'PASS Bounded diagnostic log has stage timings and no secret values' "$LAB/user-app.log"
grep -Fx 'PASS Remove one group without modifying the others' "$LAB/user-app.log"

# A confirmed denial must never trigger alternate requests.
grep -F 'GET /denied HTTP/' "$LAB/http.log"
if grep -E 'GET /denied(-base64)?/(json|singbox)' "$LAB/http.log"; then exit 1; fi

grep -Fx 'PASS Provider Xray chains preserve dependency and carry real TUN traffic' "$LAB/user-app.log"
grep -Fx 'PASS Empty gRPC service and custom VLESS credential pass real TUN' "$LAB/user-app.log"

# Verify provider display test actually executed.
grep -q "^PASS Complete logical server list preserves unavailable names and provider order" "$LAB/user-app.log"
grep -Fx 'PASS Provider balancer is one connectable logical row; actual round-robin TUN' "$LAB/user-app.log"
grep -Fx "PASS Selected subscription TCP checks, UDP unmeasured, provider order unchanged" "$LAB/user-app.log"
grep -Fx "PASS Fresh TCP measurements survive Activity reopen without another check or cross-subscription reuse" "$LAB/user-app.log"
grep -Fx "PASS AUTO only selected subscription, rejects failed HTTPS, accepts local TLS 204, cancels cleanly" "$LAB/user-app.log"

# Screenshots are from synthetic fixture Activity, never a user's subscriptions.
for screen in ping-ui https-ping-ui auto-ui provider-ui large-list-ui session-ui; do
  if ! adb exec-out run-as org.vento.xraylab.safety cat "files/$screen.png" > "$LAB/$screen.png" || ! test -s "$LAB/$screen.png"; then
    rm -f "$LAB/$screen.png"
    echo "SCREENSHOT_UNAVAILABLE $screen"
  fi
done
grep -Fx "PASS Virtualized 1500-row server list, real row selection, search and subscription scroll retention" "$LAB/user-app.log"
grep -E '^FRAME_METRICS list frames=[0-9]+ p50_ms=[0-9]+ p95_ms=[0-9]+ max_ms=[0-9]+ over32ms=[0-9]+ dropped_callbacks=[0-9]+$' "$LAB/user-app.log"
# Repeat identical subscription fixtures on actual Wi-Fi and simulated cellular.
# This is a disposable CI emulator, never a user's device or mobile operator.
for transport in wifi cellular; do
  adb shell am force-stop org.vento.xraylab.safety
  adb shell pm clear org.vento.xraylab.safety | grep -Fx Success
  adb shell cmd appops set org.vento.xraylab.safety ACTIVATE_VPN allow
  if [[ "$transport" == cellular ]]; then
    adb shell svc data enable
    adb shell svc wifi disable
  else
    adb shell svc wifi enable
    adb shell svc data disable
  fi
  # Network validation can temporarily leave a cold or reconfigured emulator
  # without a route. No instrumentation runs until the same transport can
  # actually reach the fixture. Retry only the emulator's selected radio.
  for attempt in {1..20};do if check_peer;then break;fi;sleep 1;done
  if ! check_peer;then
    adb shell ip route show table all > "$LAB/physical-$transport-first-routes.log"
    adb shell dumpsys connectivity > "$LAB/physical-$transport-first-connectivity.log"
    if [[ "$transport" == wifi ]]; then
      adb shell svc wifi disable
      sleep 2
      adb shell svc wifi enable
    else
      adb shell svc data disable
      sleep 2
      adb shell svc data enable
    fi
    for attempt in {1..20};do if check_peer;then break;fi;sleep 1;done
  fi
  if ! check_peer;then
    adb shell ip route show table all > "$LAB/physical-$transport-final-routes.log"
    adb shell dumpsys connectivity > "$LAB/physical-$transport-final-connectivity.log"
    echo "PHYSICAL_PEER_UNAVAILABLE transport=$transport";exit 1
  fi
  set +e
  timeout 90 adb shell am instrument -w -r -e transportOnly "$transport" -e realityKey "${PARAMS[0]}" -e certPin "${PARAMS[1]}" -e certDer "$(openssl x509 -in "$LAB/tls-cert.pem" -outform DER | base64 -w0)" org.vento.xraylab.safety/org.vento.xraylab.UserAppInstrumentation | tee "$LAB/auto-$transport.log"
  rc=${PIPESTATUS[0]}
  adb logcat -d > "$LAB/auto-$transport-android.log"
  if [[ "$transport" == cellular ]]; then
    adb shell svc wifi enable
    adb shell svc data disable
  fi
  set -e
  test "$rc" = 0
  grep -Fx 'APP_FAILURES=0' "$LAB/auto-$transport.log"
  grep -Fx "PASS Actual $transport AUTO category and HTTPS through TUN" "$LAB/auto-$transport.log"
  grep -Fx "TUN_TRAFFIC_TRANSPORT_PASS transport=$transport measured=1" "$LAB/auto-$transport.log"
  adb exec-out run-as org.vento.xraylab.safety cat "files/auto-$transport-ui.png" > "$LAB/auto-$transport-ui.png" || rm -f "$LAB/auto-$transport-ui.png"
done
# CI scratch emulator only: validate the seed for the next exact-version upgrade test.
adb shell am force-stop org.vento.xraylab.safety
adb shell pm clear org.vento.xraylab.safety | grep -Fx Success
timeout 45 adb shell am instrument -w -r -e mode seed org.vento.xraylab.safety/org.vento.xraylab.UpgradeInstrumentation | tee "$LAB/upgrade-seed.log"
grep -Fx 'PASS UPGRADE_SEED' "$LAB/upgrade-seed.log"

# Verify old package data still exists after the entire new package regression suite.
test "$(cat "$LAB/side-old-uid.log")" = "$(adb shell pm list packages -U org.vento.xraylab | grep '^package:org.vento.xraylab uid:')"
test "$(cat "$LAB/side-old-hash.log")" = "$(adb exec-out run-as org.vento.xraylab cat no_backup/subscriptions-v1.enc | sha256sum)"
echo "PASS SIDE_BY_SIDE_OLD_DATA_RETAINED_AFTER_FULL_SUITE" | tee -a "$LAB/side-by-side.log"


 "$LAB/user-app.log"
grep -Fx 'AUTO_TLS_RETRY_PASS exact_route=1 recovered=1 non204=1 untrusted_blocked=1 connection_closed=1' "$LAB/user-app.log"
test "$(grep -Fc 'HEALTH_TLS_ACCEPT port=19517' "$LAB/http.log")" = 2
test "$(grep -Fc 'HEALTH_TLS_FIRST_CLIENT_HELLO' "$LAB/http.log")" = 1
test "$(grep -Fc 'HEALTH_TLS_HTTP port=19517 attempt=2 code=204' "$LAB/http.log")" = 1
test "$(grep -Fc 'HEALTH_TLS_ACCEPT port=19518' "$LAB/http.log")" = 1
test "$(grep -Fc 'HEALTH_TLS_HTTP port=19518 attempt=1 code=503' "$LAB/http.log")" = 1
test "$(grep -Fc 'HEALTH_TLS_ACCEPT port=19519' "$LAB/http.log")" = 1
test "$(grep -Fc 'HEALTH_TLS_UNTRUSTED_REJECTED' "$LAB/http.log")" = 1
if grep -F 'HEALTH_TLS_HTTP port=19519' "$LAB/http.log"; then exit 1; fi
for port in 19517 19518 19519; do
  expected=1; if [ "$port" = 19517 ]; then expected=2; fi
  test "$(grep -Fc "accepted tcp:198.18.0.1:$port" "$LAB/server.log")" = "$expected"
done
grep -Fx 'CLASH_FIXED_SELECT_TUN_PASS groups=3 unavailable=7 pending=1 exact=2 dead_blocked=1' "$LAB/user-app.log"
grep -Fx 'CLASH_MULTI_SELECT_TUN_PASS cancel=1 exact=2 persisted=2 reopened=2 reorder=2 changed_pending=2' "$LAB/user-app.log"
for peer in a b; do
  expected=3; if [ "$peer" = b ]; then expected=5; fi
  test "$(grep -Fc "[clash-select-$peer -> http-fixture]" "$LAB/server.log")" = "$expected"
  test "$(grep -Fc "GET /clash-multi-$peer HTTP/1.0" "$LAB/http.log")" = 1
  test "$(grep -Fc "GET /clash-select-$peer HTTP/1.0" "$LAB/http.log")" = 2
done
grep -Fx 'SINGBOX_SELECTOR_TUN_PASS fixed=1 exact=2 udp=3 pending=1 cancel=1 persisted=2 reopened=2 reorder=2 changed_pending=2 unavailable=10 wrong_credential_blocked=1' "$LAB/user-app.log"
if grep -F "GET /sing-select-denied HTTP/" "$LAB/http.log"; then exit 1; fi
test "$(grep -Fc '[sing-select-a -> http-fixture]' "$LAB/server.log")" = 2
test "$(grep -Fc '[sing-select-b -> http-fixture]' "$LAB/server.log")" = 1
for path in fixed a b; do test "$(grep -Fc "GET /sing-select-$path HTTP/1.0" "$LAB/http.log")" = 1; done
test "$(grep -Fc '[sing-select-a -> dns-fixture]' "$LAB/server.log")" -ge 2
test "$(grep -Fc '[sing-select-b -> dns-fixture]' "$LAB/server.log")" -ge 1
for path in fixed a b; do test "$(grep -Fc "DNS b'sing-selector-$path.test' 1 answered True transport UDP" "$LAB/http.log")" = 1; done
grep -Fx 'CLASH_SELECTOR_LIVE_REFRESH_PASS exact_reorder=1 changed_pending=1 session_stable=1 no_fallback=1' "$LAB/user-app.log"
test "$(grep -Fc 'CLASH_CHOICE_SUBSCRIPTION route=DIRECT request=1' "$LAB/http.log")" = 1
test "$(grep -Fc 'CLASH_CHOICE_SUBSCRIPTION route=VPN request=1' "$LAB/http.log")" = 1
test "$(grep -Fc 'CLASH_CHOICE_SUBSCRIPTION route=VPN request=2' "$LAB/http.log")" = 1
test "$(grep -Fc 'CLASH_CHOICE_SUBSCRIPTION route=' "$LAB/http.log")" = 3
test "$(grep -Fc '[clash-select-b -> active-sub-fixture]' "$LAB/server.log")" = 2
for path in b1 b2; do test "$(grep -Fc "GET /clash-refresh-$path HTTP/1.0" "$LAB/http.log")" = 1; done
if grep -F 'GET /clash-select-dead HTTP/' "$LAB/http.log"; then exit 1; fi
grep -Fx 'PASS Measured traffic config and generation-safe rates' "$LAB/user-app.log"
grep -Fx 'TUN_TRAFFIC_UI_PASS active=1 stopped_unavailable=1' "$LAB/user-app.log"
grep -Fx 'PASS Opt-in measured traffic history intervals' "$LAB/user-app.log"
grep -Fx 'TUN_TRAFFIC_HISTORY_PASS background=1 payload=1 retired=1 cleared=1' "$LAB/user-app.log"
grep -Fx 'TUN_TRAFFIC_HISTORY_UI_PASS manual_stop=1 cleared=1' "$LAB/user-app.log"
grep -Fx 'TUN_TRAFFIC_ARCHIVE_PASS explicit=1 exact=1 reopened=1 tamper_blocked=1 deleted=1' "$LAB/user-app.log"
grep -Fx 'PASS Expiry timestamp boundaries and lead policy' "$LAB/user-app.log"
grep -Fx 'PASS Scheduled refresh policy preserves source and complete rows' "$LAB/user-app.log"
grep -Fx 'PASS Scheduled refresh timing is conservative across all intervals' "$LAB/user-app.log"
grep -Fx 'PASS Refresh ownership rejects retired requests and stale finalizers' "$LAB/user-app.log"
grep -Fx 'PASS Scheduled refresh transfers only through verified TUN and retires held request' "$LAB/user-app.log"
grep -Fx 'SCHEDULED_REFRESH_ROUTE_PASS complete=1 cooldown=1 partial_preserved=1 denial_preserved=1 held_retired=1 no_route=1' "$LAB/user-app.log"
grep -Fx 'PASS Framework scheduled refresh opt-in, exact selection and disabling a held job' "$LAB/user-app.log"
grep -Fx 'SCHEDULED_JOB_ROUTE_PASS no_route=1 updated=1 selected_identity=1 disable_held=1' "$LAB/user-app.log"
for mode in success partial denied hold job job-hold; do
  test "$(grep -c "^SCHEDULED_SUBSCRIPTION route=VPN mode=$mode$" "$LAB/http.log")" = 1
done
if grep -F 'SCHEDULED_SUBSCRIPTION route=DIRECT' "$LAB/http.log"; then exit 1; fi

grep -Fx 'STALE_CATALOG_WRITE_REJECTED_AND_ACTIVITY_RELOADED_PASS' "$LAB/user-app.log"
grep -Fx 'PRIVATE_PROCESS_OWNER_TUN_WITNESS_PASS' "$LAB/user-app.log"
grep -Fx 'MAIN_PROBE_AUTHORITY_VPN_START_PASS' "$LAB/user-app.log"
grep -Fx 'PRIVATE_PROBE_NETWORK_CAPTURE_PASS' "$LAB/user-app.log"
grep -Fx 'HTTPS_UI_METHOD_ROW_CACHE_PASS' "$LAB/user-app.log"
grep -Fx 'HTTPS_UI_METHOD_REOPEN_PASS' "$LAB/user-app.log"
grep -Fx 'PRIVATE_PROBE_HTTPS_GET_HEAD_PASS' "$LAB/user-app.log"
if [[ "$PHYSICAL_DNS_TEST" = 1 ]]; then
    grep -Fx 'PRIVATE_PROBE_PHYSICAL_DNS_PASS GET HEAD NXDOMAIN REVOKE' "$LAB/user-app.log"
    test "$(grep -c '^PHYSICAL_DNS probe-remote 1 ANSWER$' "$LAB/physical-dns.log")" -ge 4
    grep -Fx 'PHYSICAL_DNS probe-missing 1 ANSWER' "$LAB/physical-dns.log"
    grep -Fx 'PHYSICAL_DNS probe-hold 1 HOLD' "$LAB/physical-dns.log"
fi
for protocol in VLESS VLESS-REALITY VMess Trojan Shadowsocks Shadowsocks-2022 SOCKS5 HTTP HTTPS VLESS-WS-TLS VLESS-gRPC-TLS VLESS-HTTPUpgrade-TLS VLESS-XHTTP-H2 VLESS-XHTTP-H1; do
    grep -Fx "PRIVATE_PROBE_PROTOCOL_PASS $protocol GET HEAD" "$LAB/user-app.log"
done
for control in SOCKS5-AUTH HTTP-AUTH HTTPS-PIN VLESS-WS-PIN VLESS-gRPC-PIN VLESS-HTTPUpgrade-PIN VLESS-XHTTP-H2-PIN VLESS-XHTTP-H1-PIN; do
    grep -Fx "PRIVATE_PROBE_REJECT_PASS $control" "$LAB/user-app.log"
done
grep -Fx 'PRIVATE_PROBE_HTTPS_VPN_REVOCATION_PASS' "$LAB/user-app.log"
grep -Fx 'PING_DNS_CANCELLATION_PASS' "$LAB/user-app.log"
grep -Fx 'PASS Private probe process excludes actual VPN and stale token cannot release successor' "$LAB/user-app.log"
grep -Fx 'NATIVE_OWNER_TUN_WITNESS_PASS' "$LAB/user-app.log"
grep -Fx 'PASS Native ownership refuses competing VPN start and permits next exact TUN' "$LAB/user-app.log"
grep -Fx 'PASS Provider sorting UI, stable source row IDs and encrypted local override' "$LAB/user-app.log"
grep -Fx 'PASS Authenticated simple proxies import and real TUN traffic' "$LAB/user-app.log"
grep -Fx 'PASS TLS fragment preference exact scope, protected TUN and peer payload' "$LAB/user-app.log"
grep -Fx 'PASS TLS fragment VLESS Chrome and transport matrix with pinned peer' "$LAB/user-app.log"
grep -Fx 'PASS TLS fragment VLESS explicit XHTTP mode and ALPN matrix with pinned peer' "$LAB/user-app.log"
grep -Fx 'PASS TLS fragment VLESS Vision and REALITY matrix with exact inner TLS payload' "$LAB/user-app.log"
python3 - "$LAB/http.log" "$LAB/server.log" "$LAB/user-app.log" <<'FRAGMENT_WITNESS'
import re,sys
from collections import defaultdict
records=defaultdict(list)
for line in open(sys.argv[1]):
    m=re.fullmatch(r"FRAGMENT_CLIENT_HELLO port=(\d+) records=(\d+)\s*",line)
    if m:records[int(m[1])].append(int(m[2]))
for port in range(18464,18473):
    values=records[port]
    assert values,("missing peer ClientHello",port)
    # Both positive and negative certificate handshakes must independently
    # show the native setting; OFF remains a single ClientHello record.
    assert all(v==1 if port<18468 else v==2 for v in values),(port,values)
    print("FRAGMENT_WIRE_PASS",port,values,flush=True)
server=open(sys.argv[2]).read()
app=open(sys.argv[3]).read()
assert sum('"GET /vision-payload HTTP/1.0" 200' in line for line in open(sys.argv[1]))==8,"missing independent inner TLS payload witness"
for port in list(range(18500,18521))+list(range(18800,18842))+list(range(19000,19036))+list(range(19200,19212)):
    mode=(port-18500)//7 if port<18800 else (port-18800)//14 if port<19000 else (port-19000)//12 if port<19200 else (port-19200)//4
    values=records[port]
    assert values,(port,"no independent ClientHello")
    assert all(v==1 if mode==0 else v==2 for v in values),(port,values)
    assert app.count(f"FRAGMENT_TRANSPORT_PASS port={port} mode={mode}")==1,(port,"runtime case")
    if port>=19200:
        assert app.count(f"FRAGMENT_VISION_PAYLOAD_PASS port={port}\n")==int(mode!=2),(port,"inner TLS payload")
        assert app.count(f"TUN_TRAFFIC_PAYLOAD_PASS port={port} measured=1\n")==int(mode!=2),(port,"native TUN measured payload")
    # Independent Xray acceptance witness includes the isolated inbound tag
    # and final target route; pin failures must never reach either target.
    for route in ("http-fixture","https-fixture"):
        target=re.search(r"\[fragment-transport-"+str(port)+r"\s*->\s*"+route+r"\]",server)
        assert bool(target)==(mode!=2),(port,route,"payload mismatch")
    print("FRAGMENT_TRANSPORT_WIRE_PASS",port,values,flush=True)
FRAGMENT_WITNESS

grep -Fx 'SIMPLE_CONNECT_AUTH_OK 18462' "$LAB/http.log"
grep -Fx 'SIMPLE_CONNECT_AUTH_OK 18463' "$LAB/http.log"
grep -Fx 'SIMPLE_CONNECT_AUTH_REJECT' "$LAB/http.log"
grep -Fx "PASS Provider publication subtitles and logical-row retention" "$LAB/user-app.log"
grep -Fx "PASS Dead valid manual profile starts TUN without verified internet and rejects lease" "$LAB/user-app.log"
grep -Fx "PASS Manual HTTPS HEAD via the exact VPN" "$LAB/user-app.log"
grep -Fx 'PASS Sanitized skip reasons for mixed provider response and limit reporting' "$LAB/user-app.log"
grep -Fx 'PASS Open real test application and import two profiles' "$LAB/user-app.log"
grep -Fx 'PASS Connect via UI full IPv4 and IPv6 TUN VLESS/TCP' "$LAB/user-app.log"
grep -Fx 'PASS Switch via UI to FULL TUN XHTTP REALITY and disconnect' "$LAB/user-app.log"
grep -Fx 'PASS HTTPS result belongs to current VPN session and delayed old check cannot block or overwrite it' "$LAB/user-app.log"

grep -Fx 'PASS Import eleven extended protocol profiles in real Activity' "$LAB/user-app.log"
for name in 'VLESS XHTTP' 'VLESS TCP REALITY' 'VLESS XHTTP TLS' 'Hysteria2 QUIC TLS' 'VLESS WebSocket TLS' 'VLESS gRPC TLS' 'VMess TCP' 'Trojan TLS' 'Shadowsocks AEAD' 'Shadowsocks 2022' 'VLESS HTTPUpgrade TLS'; do
  grep -Fx "PASS UI TUN $name" "$LAB/user-app.log"
done
grep -Fx 'PASS Repeat TCP REALITY after all protocol switches' "$LAB/user-app.log"
grep -Fx 'PASS Repeat XHTTP REALITY after all protocol switches' "$LAB/user-app.log"

grep -Fx 'PASS Real HTTPS subscriptions, stable HWID, denial and format fallback' "$LAB/user-app.log"
grep -Fx "ACTIVE_SUBSCRIPTION_VPN_ROUTE_PASS session-stable; disconnect cancelled; snapshot preserved" "$LAB/user-app.log"
test "$(grep -c '^ACTIVE_SUBSCRIPTION route=DIRECT ' "$LAB/http.log")" = 1
test "$(grep -c '^ACTIVE_SUBSCRIPTION route=VPN ' "$LAB/http.log")" = 2
grep -Fx 'PASS Legacy selection migrates once and stale snapshot cannot select another row' "$LAB/user-app.log"
grep -Fx 'LEGACY_SELECTION_MIGRATION_PASS migrated=1 stale_rejected=1 explicit_reselect=1' "$LAB/user-app.log"
grep -Fx 'PASS Encrypted groups restore after Activity recreation' "$LAB/user-app.log"
grep -Fx 'PASS Bounded diagnostic log has stage timings and no secret values' "$LAB/user-app.log"
grep -Fx 'PASS Remove one group without modifying the others' "$LAB/user-app.log"

# A confirmed denial must never trigger alternate requests.
grep -F 'GET /denied HTTP/' "$LAB/http.log"
if grep -E 'GET /denied(-base64)?/(json|singbox)' "$LAB/http.log"; then exit 1; fi

grep -Fx 'PASS Provider Xray chains preserve dependency and carry real TUN traffic' "$LAB/user-app.log"
grep -Fx 'PASS Empty gRPC service and custom VLESS credential pass real TUN' "$LAB/user-app.log"

# Verify provider display test actually executed.
grep -q "^PASS Complete logical server list preserves unavailable names and provider order" "$LAB/user-app.log"
grep -Fx 'PASS Provider balancer is one connectable logical row; actual round-robin TUN' "$LAB/user-app.log"
grep -Fx "PASS Selected subscription TCP checks, UDP unmeasured, provider order unchanged" "$LAB/user-app.log"
grep -Fx "PASS Fresh TCP measurements survive Activity reopen without another check or cross-subscription reuse" "$LAB/user-app.log"
grep -Fx "PASS AUTO only selected subscription, rejects failed HTTPS, accepts local TLS 204, cancels cleanly" "$LAB/user-app.log"

# Screenshots are from synthetic fixture Activity, never a user's subscriptions.
for screen in ping-ui https-ping-ui auto-ui provider-ui large-list-ui session-ui; do
  if ! adb exec-out run-as org.vento.xraylab.safety cat "files/$screen.png" > "$LAB/$screen.png" || ! test -s "$LAB/$screen.png"; then
    rm -f "$LAB/$screen.png"
    echo "SCREENSHOT_UNAVAILABLE $screen"
  fi
done
grep -Fx "PASS Virtualized 1500-row server list, real row selection, search and subscription scroll retention" "$LAB/user-app.log"
grep -E '^FRAME_METRICS list frames=[0-9]+ p50_ms=[0-9]+ p95_ms=[0-9]+ max_ms=[0-9]+ over32ms=[0-9]+ dropped_callbacks=[0-9]+$' "$LAB/user-app.log"
# Repeat identical subscription fixtures on actual Wi-Fi and simulated cellular.
# This is a disposable CI emulator, never a user's device or mobile operator.
for transport in wifi cellular; do
  adb shell am force-stop org.vento.xraylab.safety
  adb shell pm clear org.vento.xraylab.safety | grep -Fx Success
  adb shell cmd appops set org.vento.xraylab.safety ACTIVATE_VPN allow
  if [[ "$transport" == cellular ]]; then
    adb shell svc data enable
    adb shell svc wifi disable
  else
    adb shell svc wifi enable
    adb shell svc data disable
  fi
  # Network validation can temporarily leave a cold or reconfigured emulator
  # without a route. No instrumentation runs until the same transport can
  # actually reach the fixture. Retry only the emulator's selected radio.
  for attempt in {1..20};do if check_peer;then break;fi;sleep 1;done
  if ! check_peer;then
    adb shell ip route show table all > "$LAB/physical-$transport-first-routes.log"
    adb shell dumpsys connectivity > "$LAB/physical-$transport-first-connectivity.log"
    if [[ "$transport" == wifi ]]; then
      adb shell svc wifi disable
      sleep 2
      adb shell svc wifi enable
    else
      adb shell svc data disable
      sleep 2
      adb shell svc data enable
    fi
    for attempt in {1..20};do if check_peer;then break;fi;sleep 1;done
  fi
  if ! check_peer;then
    adb shell ip route show table all > "$LAB/physical-$transport-final-routes.log"
    adb shell dumpsys connectivity > "$LAB/physical-$transport-final-connectivity.log"
    echo "PHYSICAL_PEER_UNAVAILABLE transport=$transport";exit 1
  fi
  set +e
  timeout 90 adb shell am instrument -w -r -e transportOnly "$transport" -e realityKey "${PARAMS[0]}" -e certPin "${PARAMS[1]}" -e certDer "$(openssl x509 -in "$LAB/tls-cert.pem" -outform DER | base64 -w0)" org.vento.xraylab.safety/org.vento.xraylab.UserAppInstrumentation | tee "$LAB/auto-$transport.log"
  rc=${PIPESTATUS[0]}
  adb logcat -d > "$LAB/auto-$transport-android.log"
  if [[ "$transport" == cellular ]]; then
    adb shell svc wifi enable
    adb shell svc data disable
  fi
  set -e
  test "$rc" = 0
  grep -Fx 'APP_FAILURES=0' "$LAB/auto-$transport.log"
  grep -Fx "PASS Actual $transport AUTO category and HTTPS through TUN" "$LAB/auto-$transport.log"
  grep -Fx "TUN_TRAFFIC_TRANSPORT_PASS transport=$transport measured=1" "$LAB/auto-$transport.log"
  adb exec-out run-as org.vento.xraylab.safety cat "files/auto-$transport-ui.png" > "$LAB/auto-$transport-ui.png" || rm -f "$LAB/auto-$transport-ui.png"
done
# CI scratch emulator only: validate the seed for the next exact-version upgrade test.
adb shell am force-stop org.vento.xraylab.safety
adb shell pm clear org.vento.xraylab.safety | grep -Fx Success
timeout 45 adb shell am instrument -w -r -e mode seed org.vento.xraylab.safety/org.vento.xraylab.UpgradeInstrumentation | tee "$LAB/upgrade-seed.log"
grep -Fx 'PASS UPGRADE_SEED' "$LAB/upgrade-seed.log"

# Verify old package data still exists after the entire new package regression suite.
test "$(cat "$LAB/side-old-uid.log")" = "$(adb shell pm list packages -U org.vento.xraylab | grep '^package:org.vento.xraylab uid:')"
test "$(cat "$LAB/side-old-hash.log")" = "$(adb exec-out run-as org.vento.xraylab cat no_backup/subscriptions-v1.enc | sha256sum)"
echo "PASS SIDE_BY_SIDE_OLD_DATA_RETAINED_AFTER_FULL_SUITE" | tee -a "$LAB/side-by-side.log"


