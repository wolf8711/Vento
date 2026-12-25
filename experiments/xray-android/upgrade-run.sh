#!/usr/bin/env bash
# GitHub's scratch Android emulator only. Never use a user's signing key or device.
set -euo pipefail
LAB=/tmp/xray-lab
OLD="$LAB/upgrade-baseline.apk"
NEW=experiments/xray-android/app/build/outputs/apk/debug/app-debug.apk
SIGNER="$(find "$ANDROID_HOME/build-tools" -type f -name apksigner | sort -V | tail -1)"
test -x "$SIGNER"
test -f "$HOME/.android/debug.keystore"
"$SIGNER" verify "$OLD"
"$SIGNER" verify "$NEW"
# Old CI artifact was signed by a different ephemeral debug key. Re-sign it for this test
# with the current runner's standard debug keystore so Android accepts the upgrade.
"$SIGNER" sign --ks "$HOME/.android/debug.keystore" --ks-key-alias androiddebugkey --ks-pass pass:android --key-pass pass:android --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true --v4-signing-enabled false --out "$LAB/upgrade-baseline-resigned.apk" "$OLD"
"$SIGNER" verify --print-certs "$LAB/upgrade-baseline-resigned.apk" > "$LAB/upgrade-old-signature.log"
"$SIGNER" verify --print-certs "$NEW" > "$LAB/upgrade-new-signature.log"
old_cert="$(grep -F 'Signer #1 certificate SHA-256 digest:' "$LAB/upgrade-old-signature.log")"
new_cert="$(grep -F 'Signer #1 certificate SHA-256 digest:' "$LAB/upgrade-new-signature.log")"
test -n "$old_cert" && test "$old_cert" = "$new_cert"
python3 - "$OLD" "$LAB/upgrade-baseline-resigned.apk" <<'PY'
import sys, hashlib, zipfile
def digests(path):
    with zipfile.ZipFile(path) as a:
        return {i.filename:hashlib.sha256(a.read(i)).hexdigest() for i in a.infolist() if not i.is_dir()}
assert digests(sys.argv[1])==digests(sys.argv[2]),"Baseline payload changed"
PY
adb install "$LAB/upgrade-baseline-resigned.apk" | tee "$LAB/upgrade-install-old.log"
grep -Fx Success "$LAB/upgrade-install-old.log"
timeout 45 adb shell am instrument -w -r -e mode seed org.vento.xraylab/.UpgradeInstrumentation | tee "$LAB/upgrade-old-seed.log"
grep -Fx 'PASS UPGRADE_SEED' "$LAB/upgrade-old-seed.log"
adb shell am force-stop org.vento.xraylab
adb install -r "$NEW" | tee "$LAB/upgrade-install-new.log"
grep -Fx Success "$LAB/upgrade-install-new.log"
timeout 45 adb shell am instrument -w -r -e mode verify org.vento.xraylab/.UpgradeInstrumentation | tee "$LAB/upgrade-verify.log"
grep -Fx 'PASS UPGRADE_VERIFY' "$LAB/upgrade-verify.log"
# Clean this disposable CI emulator only before the normal fixture suite.
adb shell am force-stop org.vento.xraylab
adb shell pm clear org.vento.xraylab | grep -Fx Success
