#!/usr/bin/env bash
# Exact app APK and independent UID; disposable CI emulator only.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
LAB=/tmp/xray-lab
OUT="$LAB/split-routing"
mkdir -p "$OUT"
sha256sum "$LAB/app-debug.apk" "$LAB/probe.apk" > "$OUT/apk.log"
cat > "$OUT/server.template.json" <<'JSON'
{
 "log":{"loglevel":"debug"},
 "inbounds":[{"listen":"127.0.0.1","port":__CORE_PORT__,"protocol":"vless","settings":{"clients":[{"id":"b020a110-e78c-4c64-a819-dfcd29b82ea8"}],"decryption":"none"},"streamSettings":{"network":"tcp"}}],
 "outbounds":[{"tag":"blocked","protocol":"blackhole","settings":{}},{"tag":"split-peer","protocol":"freedom","settings":{"redirect":"127.0.0.1:39131","firewall":[{"action":"allow","ip":["127.0.0.1/32"],"network":"tcp","port":"39131"},{"action":"block"}]}}],
 "routing":{"rules":[{"type":"field","ip":["10.0.2.2/32"],"network":"tcp","port":"39130","outboundTag":"split-peer"}]}
}
JSON
python3 experiments/xray-android/qa/split-routing-peer.py "$OUT/peer.jsonl" > "$OUT/peer.log" 2>&1 &
PEER_PID=$!
XRAY_PID=""
cleanup(){
  adb logcat -d -t 20000 > "$OUT/logcat.txt" 2>&1 || true
  adb shell dumpsys connectivity > "$OUT/after-connectivity.txt" 2>&1 || true
  if [[ -n "$XRAY_PID" ]]; then kill "$XRAY_PID" 2>/dev/null || true; fi
  kill "$PEER_PID" 2>/dev/null || true
}
trap cleanup EXIT
for n in {1..20};do grep -q SPLIT_PEERS_READY "$OUT/peer.log" && break;sleep 1;done
grep -Fx SPLIT_PEERS_READY "$OUT/peer.log"
# One prior fixture failed before app installation because host port 39081
# was occupied. Choose a free ephemeral loopback port and verify its owner
# before any client request; never adopt a pre-existing listener.
owned_core_listener(){
  python3 - "$1" "$2" <<'PY_OWNER'
import pathlib, sys
pid, port = int(sys.argv[1]), int(sys.argv[2])
proc = pathlib.Path("/proc") / str(pid)
local = f"0100007F:{port:04X}"
try:
    sockets = {p.readlink().as_posix() for p in (proc/"fd").iterdir() if p.is_symlink()}
    matches = []
    for line in (proc/"net/tcp").read_text().splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 10 and cols[1] == local and cols[3] == "0A" and f"socket:[{cols[9]}]" in sockets:
            matches.append(cols[9])
except (OSError, ValueError):
    sys.exit(1)
if len(matches) != 1:
    sys.exit(1)
print(f"OWNED_TCP_LISTENER pid={pid} port={port} inode={matches[0]}")
PY_OWNER
}
core_ready=0
for attempt in {1..5}; do
  core_port="$(python3 - <<'PY_PORT'
import socket
with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
    s.bind(("127.0.0.1",0))
    print(s.getsockname()[1])
PY_PORT
)"
  test "$core_port" -ge 1024
  test "$core_port" -le 65535
  test "$core_port" != 39130
  test "$core_port" != 39131
  sed "s/__CORE_PORT__/$core_port/" "$OUT/server.template.json" > "$OUT/server.json"
  "$LAB/libxray-linux-x64/xray" run -config "$OUT/server.json" -set-dns=false > "$OUT/server-attempt-$attempt.log" 2>&1 &
  XRAY_PID=$!
  for sample in {1..25}; do
    if ! kill -0 "$XRAY_PID" 2>/dev/null; then break; fi
    if owned_core_listener "$XRAY_PID" "$core_port" > "$OUT/core-owner.txt"; then
      core_ready=1
      break
    fi
    sleep 0.2
  done
  cp "$OUT/server-attempt-$attempt.log" "$OUT/server.log"
  if [[ "$core_ready" == 1 ]]; then break; fi
  if kill -0 "$XRAY_PID" 2>/dev/null; then
    echo "Xray started without verified listener ownership" >&2
    exit 1
  fi
  wait "$XRAY_PID" || true
  XRAY_PID=""
  grep -Fq 'address already in use' "$OUT/server-attempt-$attempt.log" || exit 1
done
test "$core_ready" = 1
kill -0 "$XRAY_PID"
echo "SPLIT_CORE_PORT_OWNED port=$core_port pid=$XRAY_PID" | tee "$OUT/core-port.txt"
adb install -r "$LAB/app-debug.apk"
adb install -r "$LAB/probe.apk"
adb shell cmd appops set org.vento.xraylab.safety ACTIVATE_VPN allow
adb shell pm list packages -U | grep -E '^package:(org.vento.xraylab.safety|com.vento.leakprobe) uid:' | tee "$OUT/independent-uids.log"
test "$(awk -F'uid:' '{print $2}' "$OUT/independent-uids.log" | sort -u | wc -l)" = 2
# Split rules are tested against a stable physical transport here. API 29
# switched CELLULAR -> WIFI mid-test on the prior run, after a real TUN
# had been established; network transition behavior is exercised separately.
API="$(adb shell getprop ro.build.version.sdk | tr -d '\r')"
if [ "$API" = 29 ]; then
  adb shell svc wifi disable
  adb shell svc data enable
elif [ "$API" = 33 ]; then
  # The latest split fixture changed CELLULAR101 -> WIFI100 while a scoped
  # TUN was starting. This matrix tests fixed split rules, not a physical
  # handoff (the separate AUTO Wi-Fi/cellular tests retain that coverage).
  # Use one physical transport on this disposable emulator only.
  adb shell svc wifi enable
  adb shell svc data disable
else
  adb shell svc wifi enable
  adb shell svc data enable
fi
check_peer(){
  printf '00000000000000000000000000000000\n' | timeout 6 adb shell 'toybox nc -w 3 10.0.2.2 39130' | grep -Fx 'direct:00000000000000000000000000000000'
}
ready=0
for attempt in {1..30};do if check_peer;then ready=1;break;fi;sleep 1;done
test "$ready" = 1
if [ "$API" = 29 ]; then
  # Prove the same default netId and the exact local peer three times.
  default_id=""
  for sample in 1 2 3; do
    adb shell dumpsys connectivity > "$OUT/default-$sample.txt"
    current="$(sed -n 's/.*Active default network: *\([0-9][0-9]*\).*/\1/p' "$OUT/default-$sample.txt" | head -1)"
    test -n "$current"
    grep -qE "NetworkAgentInfo.*(MOBILE|CELLULAR).*network\{$current\}" "$OUT/default-$sample.txt"
    if [ -z "$default_id" ]; then default_id="$current"; else test "$current" = "$default_id"; fi
    check_peer
    sleep 2
  done
  echo "SPLIT_STATIC_CELLULAR_PREFLIGHT api=29 samples=3" | tee "$OUT/transport-preflight.txt"
elif [ "$API" = 33 ]; then
  # The disposable Wi-Fi can briefly lose the local peer even with an unchanged
  # validated default. Require three consecutive exact samples before admitting
  # the instrumentation, restarting only this preflight streak. Never retry
  # any instrumented split scenario or weaken the independent host assertions.
  default_id=""
  stable=0
  for attempt in {1..20}; do
    dump="$OUT/default-attempt-$attempt.txt"
    adb shell dumpsys connectivity > "$dump"
    current="$(sed -n 's/.*Active default network: *\([0-9][0-9]*\).*/\1/p' "$dump" | head -1)"
    if [ -n "$current" ] && grep -qE "NetworkAgentInfo.*network\{$current\}.*WIFI CONNECTED.*Capabilities: [^]]*(&| )VALIDATED(&| |])" "$dump" && check_peer; then
      if [ "$current" != "$default_id" ]; then stable=0; default_id="$current"; fi
      stable=$((stable+1))
      cp "$dump" "$OUT/default-$stable.txt"
      echo "SPLIT_WIFI_PREFLIGHT_SAMPLE attempt=$attempt netId=$current consecutive=$stable" | tee -a "$OUT/transport-attempts.txt"
      if [ "$stable" = 3 ]; then break; fi
    else
      echo "SPLIT_WIFI_PREFLIGHT_RESET attempt=$attempt netId=${current:-none}" | tee -a "$OUT/transport-attempts.txt"
      default_id=""
      stable=0
    fi
    sleep 2
  done
  test "$stable" = 3
  echo "SPLIT_STATIC_WIFI_PREFLIGHT api=33 samples=3 netId=$default_id" | tee "$OUT/transport-preflight.txt"
fi
adb shell ip -4 addr show > "$OUT/interfaces.txt"
adb shell dumpsys connectivity > "$OUT/before-connectivity.txt"
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
adb logcat -c
timeout 240 adb shell am instrument -w -r -e split_core_port "$core_port" org.vento.xraylab.safety/org.vento.xraylab.SplitRoutingInstrumentation | tee "$OUT/instrumentation.txt"
# am instrument -r prefixes the first stream line; require the exact port once.
test "$(grep -Fxc "INSTRUMENTATION_RESULT: stream=SPLIT_CORE_PORT port=$core_port" "$OUT/instrumentation.txt")" = 1
grep -Fx APP_FAILURES=0 "$OUT/instrumentation.txt"
grep -Fx 'XRAY_ICMP_CAPABILITY_PASS ipv4_echo=2 ipv6_parser=1 cancel_before=1 vpn_denied=1 no_tcp_fallback=1' "$OUT/instrumentation.txt"
grep -Fx 'XRAY_ICMP_BATCH_PASS real_echo=1 host_dedup=1 tcp_isolated=1 cancelled=1 retired=1 source_policy=1' "$OUT/instrumentation.txt"
python3 experiments/xray-android/qa/verify-split-routing.py "$OUT/instrumentation.txt" "$OUT/peer.jsonl" | tee "$OUT/verification.txt"

