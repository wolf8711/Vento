#!/usr/bin/env bash
set -euo pipefail
out="${1:?output}"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?missing SDK}}"
bt="$sdk/build-tools/36.0.0"
jar="$sdk/platforms/android-36/android.jar"
tmp="$RUNNER_TEMP/vento-leakprobe-build"
mkdir -p "$tmp/classes" "$tmp/dex" "$out"
src="experiments/xray-android/qa/leakprobe"
javac -source 8 -target 8 -classpath "$jar" -d "$tmp/classes" "$src/ProbeReceiver.java" "$src/LongProbeService.java" "$src/WidgetHostActivity.java" "$src/LanProbeReceiver.java" "$src/SplitProbeReceiver.java"
"$bt/d8" --min-api 29 --lib "$jar" --output "$tmp/dex" $(find "$tmp/classes" -name '*.class')
"$bt/aapt2" link -I "$jar" --manifest "$src/AndroidManifest.xml" -o "$tmp/unsigned.apk" \
    --min-sdk-version 29 --target-sdk-version 35 --version-code 1 --version-name QA
zip -j "$tmp/unsigned.apk" "$tmp/dex/classes.dex"
"$bt/zipalign" -f -p 4 "$tmp/unsigned.apk" "$tmp/aligned.apk"
# Deliberately separate disposable signer; never production key material.
keytool -genkeypair -alias leakqa -keyalg RSA -keysize 2048 -validity 365 \
    -dname "CN=Vento Leak QA Local" -storetype PKCS12 -keystore "$tmp/qa.p12" -storepass qa-only-123 -keypass qa-only-123
"$bt/apksigner" sign --ks "$tmp/qa.p12" --ks-key-alias leakqa --ks-pass pass:qa-only-123 \
    --key-pass pass:qa-only-123 --out "$out/probe.apk" "$tmp/aligned.apk"
"$bt/apksigner" verify --print-certs "$out/probe.apk" > "$out/probe-signer.txt"
