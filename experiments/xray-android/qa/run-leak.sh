#!/usr/bin/env bash
# Synthetic independent app UID, never real subscriber traffic.
set -euo pipefail
LAB=/tmp/xray-lab
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
adb shell am force-stop org.vento.xraylab
adb shell pm clear org.vento.xraylab | grep -Fx Success
adb shell cmd appops set org.vento.xraylab ACTIVATE_VPN allow
adb shell settings put global private_dns_mode off
adb shell svc wifi enable
adb shell svc data disable
adb install "$LAB/probe.apk"
adb shell pm list packages -U | grep -E '^package:(org.vento.xraylab|com.vento.leakprobe) uid:' | tee "$LAB/independent-uids.log"
test "$(awk -F'uid:' '{print $2}' "$LAB/independent-uids.log" | sort -u | wc -l)" = 2
cat > "$LAB/leak-server.json" <<'JSON'
{
  "log":{"loglevel":"warning"},
  "inbounds":[
    {"listen":"127.0.0.1","port":39081,"protocol":"vless","settings":{"clients":[{"id":"b020a110-e78c-4c64-a819-dfcd29b82ea8"}],"decryption":"none"},"streamSettings":{"network":"tcp"}},
    {"listen":"127.0.0.1","port":39082,"protocol":"shadowsocks","settings":{"method":"aes-128-gcm","password":"qa-local-password","network":"tcp,udp"}}
  ],
  "outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":39090}]}}]
}
JSON
sudo -n python3 experiments/xray-android/qa/leak-peers.py --out "$LAB/peer.jsonl" > "$LAB/leak-peer.log" 2>&1 &
peer_pid=$!
"$LAB/libxray-linux-x64/xray" run -config "$LAB/leak-server.json" -set-dns=false > "$LAB/leak-core.log" 2>&1 &
core_pid=$!
cleanup(){
  adb logcat -d -t 20000 > "$LAB/logcat.txt" 2>&1 || true
  kill "$core_pid" 2>/dev/null || true
  sudo kill "$peer_pid" 2>/dev/null || true
}
trap cleanup EXIT
for n in $(seq 1 30);do
  grep -q LEAK_PEERS_READY "$LAB/leak-peer.log" && break
  sleep 1
done
grep -q LEAK_PEERS_READY "$LAB/leak-peer.log"
kill -0 "$core_pid"
adb logcat -c
timeout 150 adb shell am instrument -w -r -e leakOnly true org.vento.xraylab/.UserAppInstrumentation | tee "$LAB/leak-instrumentation.log"
grep -Fx 'APP_FAILURES=0' "$LAB/leak-instrumentation.log"
grep -Fx 'PASS Independent UID dual-stack VLESS/Shadowsocks/dead manual TUN' "$LAB/leak-instrumentation.log"
