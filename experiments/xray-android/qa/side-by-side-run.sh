#!/usr/bin/env bash
# Independent test package installation on disposable emulator; never uninstall old data.
set -euo pipefail
LAB=/tmp/xray-lab
OLD="$LAB/upgrade-baseline.apk"
NEW=experiments/xray-android/app/build/outputs/apk/debug/app-debug.apk
test "${GITHUB_ACTIONS:-}" = true
test "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" = 1
adb install "$OLD" | tee "$LAB/side-old-install.log"
timeout 45 adb shell am instrument -w -r -e mode seed org.vento.xraylab/.UpgradeInstrumentation | tee "$LAB/side-old-seed.log"
grep -Fx 'PASS UPGRADE_SEED' "$LAB/side-old-seed.log"
adb shell am force-stop org.vento.xraylab
old_uid="$(adb shell pm list packages -U org.vento.xraylab | grep '^package:org.vento.xraylab uid:')"
old_hash="$(adb exec-out run-as org.vento.xraylab cat no_backup/subscriptions-v1.enc | sha256sum)"
test -n "$old_uid" && test -n "$old_hash"
printf '%s\n' "$old_uid" > "$LAB/side-old-uid.log"
printf '%s\n' "$old_hash" > "$LAB/side-old-hash.log"
adb install "$NEW" | tee "$LAB/side-new-install.log"
new_uid="$(adb shell pm list packages -U org.vento.xraylab.safety | grep '^package:org.vento.xraylab.safety uid:')"
test -n "$new_uid" && test "${old_uid##*uid:}" != "${new_uid##*uid:}"
test "$old_uid" = "$(adb shell pm list packages -U org.vento.xraylab | grep '^package:org.vento.xraylab uid:')"
test "$old_hash" = "$(adb exec-out run-as org.vento.xraylab cat no_backup/subscriptions-v1.enc | sha256sum)"
echo "PASS SIDE_BY_SIDE_OLD_UID_AND_ENCRYPTED_STORE_UNCHANGED" | tee "$LAB/side-by-side.log"
