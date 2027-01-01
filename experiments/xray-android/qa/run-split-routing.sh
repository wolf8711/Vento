#!/usr/bin/env bash
# Exact app APK and independent UID; disposable CI emulator only.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
LAB=/tmp/xray-lab
OUT="$LAB/split-routing"
mkdir -p "$OUT"
sha256sum "$LAB/app-debug.apk" "$LAB/probe.apk" > "$OUT/apk.log"
cat > "$OUT/server.json" <<'JSON'
{
 "log":{"loglevel":"debug"},
 "inbounds":[{"listen":"127.0.0.1","port":39081,"protocol":"vless","settings":{"clients":[{"id":"b020a110-e78c-4c64-a819-dfcd29b82ea8"}],"decryption":"none"},"streamSettings":{"network":"tcp"}}],
 "outbounds":[{"tag":"blocked","protocol":"blackhole","settings":{}},{"tag":"split-peer","protocol":"freedom","settings":{"redirect":"127.0.0.1:39131","firewall":[{"action":"allow","ip":["127.0.0.1/32"],"network":"tcp","port":"39131"},{"action":"block"}]}}],
 "routing":{"rules":[{"type":"field","ip":["10.0.2.2/32"],"network":"tcp","port":"39130","outboundTag":"split-peer"}]}
}
JSON
python3 experiments/xray-android/qa/split-routing-peer.py "$OUT/peer.jsonl" > "$OUT/peer.log" 2>&1 &
PEER_PID=$!
"$LAB/libxray-linux-x64/xray" run -config "$OUT/server.json" -set-dns=false > "$OUT/server.log" 2>&1 &
XRAY_PID=$!
cleanup(){
  adb logcat -d -t 20000 > "$OUT/logcat.txt" 2>&1 || true
  adb shell dumpsys connectivity > "$OUT/after-connectivity.txt" 2>&1 || true
  kill "$XRAY_PID" "$PEER_PID" 2>/dev/null || true
}
trap cleanup EXIT
for n in {1..20};do grep -q SPLIT_PEERS_READY "$OUT/peer.log" && break;sleep 1;done
grep -Fx SPLIT_PEERS_READY "$OUT/peer.log"
kill -0 "$XRAY_PID"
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
fi
adb shell ip -4 addr show > "$OUT/interfaces.txt"
adb shell dumpsys connectivity > "$OUT/before-connectivity.txt"
adb shell input keyevent KEYCODE_WAKEUP
adb shell wm dismiss-keyguard
adb logcat -c
timeout 240 adb shell am instrument -w -r org.vento.xraylab.safety/org.vento.xraylab.SplitRoutingInstrumentation | tee "$OUT/instrumentation.txt"
grep -Fx APP_FAILURES=0 "$OUT/instrumentation.txt"
grep -Fx 'XRAY_ICMP_CAPABILITY_PASS ipv4_echo=2 ipv6_parser=1 cancel_before=1 vpn_denied=1 no_tcp_fallback=1' "$OUT/instrumentation.txt"
python3 experiments/xray-android/qa/verify-split-routing.py "$OUT/instrumentation.txt" "$OUT/peer.jsonl" | tee "$OUT/verification.txt"
