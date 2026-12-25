#!/usr/bin/env bash
# GitHub's scratch Android emulator only. Never use a user's signing key or device.
set -euo pipefail
LAB=/tmp/xray-lab
OLD="$LAB/upgrade-baseline.apk"
NEW=experiments/xray-android/app/build/outputs/apk/debug/app-debug.apk
# Generate a throwaway key independent of the runner's Gradle signing location.
# Both APKs are verified against their original contents; the real deliverable is unchanged.
stage=setup
trap 'rc=$?; echo "UPGRADE_FAILED stage=$stage rc=$rc" | tee -a "$LAB/upgrade-stage.log" >&2; exit "$rc"' ERR
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
test -n "$sdk"
SIGNER="$sdk/build-tools/35.0.0/apksigner"
if [[ ! -x "$SIGNER" ]]; then
  SIGNER="$(find -L "$sdk/build-tools" -type f -name apksigner | sort -V | tail -1)"
fi
test -x "$SIGNER"
echo "UPGRADE_STAGE verify_original" | tee -a "$LAB/upgrade-stage.log"
stage=verify_original
"$SIGNER" verify "$OLD"
"$SIGNER" verify "$NEW"
stage=generate_test_key
key="$LAB/upgrade-ci-only.p12"
umask 077
keytool -genkeypair -alias upgradefixture -keystore "$key" -storetype PKCS12 -storepass android -keypass android -dname 'CN=Vento disposable CI upgrade fixture' -keyalg RSA -keysize 2048 -validity 2
trap 'rm -f "$key"' EXIT
stage=resign_test_apks
for source in "$OLD" "$NEW"; do
  if [[ "$source" == "$OLD" ]]; then output="$LAB/upgrade-baseline-resigned.apk"; else output="$LAB/upgrade-current-resigned.apk"; fi
  "$SIGNER" sign --ks "$key" --ks-key-alias upgradefixture --ks-pass pass:android --key-pass pass:android --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true --v4-signing-enabled false --out "$output" "$source"
done
stage=check_signers
"$SIGNER" verify --print-certs "$LAB/upgrade-baseline-resigned.apk" > "$LAB/upgrade-old-signature.log"
"$SIGNER" verify --print-certs "$LAB/upgrade-current-resigned.apk" > "$LAB/upgrade-new-signature.log"
old_cert="$(grep -F 'Signer #1 certificate SHA-256 digest:' "$LAB/upgrade-old-signature.log")"
new_cert="$(grep -F 'Signer #1 certificate SHA-256 digest:' "$LAB/upgrade-new-signature.log")"
test -n "$old_cert" && test "$old_cert" = "$new_cert"
stage=check_payloads
python3 - "$OLD" "$LAB/upgrade-baseline-resigned.apk" "$NEW" "$LAB/upgrade-current-resigned.apk" <<'PYCODE'
import sys, hashlib, zipfile
def digests(path):
    with zipfile.ZipFile(path) as a:
        return {i.filename:hashlib.sha256(a.read(i)).hexdigest() for i in a.infolist() if not i.is_dir()}
assert digests(sys.argv[1])==digests(sys.argv[2]),"Baseline payload changed"
assert digests(sys.argv[3])==digests(sys.argv[4]),"Current payload changed"
print("PASS UPGRADE_IDENTICAL_PAYLOADS")
PYCODE
stage=install_old
adb install "$LAB/upgrade-baseline-resigned.apk" | tee "$LAB/upgrade-install-old.log"
grep -Fx Success "$LAB/upgrade-install-old.log"
stage=seed_old
timeout 45 adb shell am instrument -w -r -e mode seed org.vento.xraylab/.UpgradeInstrumentation | tee "$LAB/upgrade-old-seed.log"
grep -Fx 'PASS UPGRADE_SEED' "$LAB/upgrade-old-seed.log"
adb shell am force-stop org.vento.xraylab
stage=install_new
adb install -r "$LAB/upgrade-current-resigned.apk" | tee "$LAB/upgrade-install-new.log"
grep -Fx Success "$LAB/upgrade-install-new.log"
stage=verify_upgrade
timeout 45 adb shell am instrument -w -r -e mode verify org.vento.xraylab/.UpgradeInstrumentation | tee "$LAB/upgrade-verify.log"
grep -Fx 'PASS UPGRADE_VERIFY' "$LAB/upgrade-verify.log"
# Clean this disposable CI emulator only before the normal fixture suite.
adb shell am force-stop org.vento.xraylab
stage=clear_fixture
adb shell pm clear org.vento.xraylab | grep -Fx Success
# Remove the temporary package before installing the unchanged original CI APK.
adb uninstall org.vento.xraylab | grep -Fx Success
echo "PASS UPGRADE_TRANSACTION" | tee -a "$LAB/upgrade-stage.log"
