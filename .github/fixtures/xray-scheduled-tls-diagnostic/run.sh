#!/usr/bin/env bash
set -eu
OUT=/tmp/xray-lab/scheduled
mkdir -p "$OUT"
# Header metadata only, restricted to synthetic fixture endpoints.
sudo -n sh -c 'echo $$ > "$1"; exec tcpdump -i lo -nn -tttt -l -s 96 "tcp and (port 18443 or port 18456 or port 18080)"' sh "$OUT/capture.pid" >"$OUT/loopback-tcp-headers.log" 2>"$OUT/capture.log" &
capture=$!
cleanup() {
  if [[ -s "$OUT/capture.pid" ]]; then sudo -n kill -INT "$(cat "$OUT/capture.pid")" 2>/dev/null || true; fi
  wait "$capture" || true
}
trap cleanup EXIT
for i in {1..20}; do [[ -s "$OUT/capture.log" ]] && break; sleep .1; done
grep -F "listening on lo" "$OUT/capture.log"
set +e
bash experiments/xray-android/qa/run-scheduled.sh
rc=$?
set -e
sudo -n ss -tnp '( sport = :18443 or dport = :18443 or sport = :18456 or dport = :18456 or sport = :18080 or dport = :18080 )' >"$OUT/host-sockets-final.log"
exit "$rc"
