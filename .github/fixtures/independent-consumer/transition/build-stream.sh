#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?Android SDK is required}}"
platform="$sdk/platforms/android-35/android.jar"
bt="$sdk/build-tools/35.0.0"
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
mkdir "$out/classes" "$out/dex"
javac -source 8 -target 8 -classpath "$platform" -d "$out/classes" StreamInstrumentation.java
"$bt/d8" --min-api 29 --lib "$platform" --output "$out/dex" $(find "$out/classes" -name '*.class' -print)
sed 's/\.CanaryInstrumentation/\.StreamInstrumentation/' ../AndroidManifest.xml > "$out/AndroidManifest.xml"
"$bt/aapt2" link -I "$platform" --manifest "$out/AndroidManifest.xml" -o "$out/unsigned.apk"
(cd "$out/dex" && zip -q "$out/unsigned.apk" classes.dex)
"$bt/zipalign" -f 4 "$out/unsigned.apk" "$out/aligned.apk"
keytool -genkeypair -keystore "$out/fixture.jks" -storepass onlyforfixture -keypass onlyforfixture -alias independent-fixture -dname 'CN=Isolated Consumer Fixture' -keyalg RSA -keysize 2048 -validity 1
"$bt/apksigner" sign --ks "$out/fixture.jks" --ks-pass pass:onlyforfixture --key-pass pass:onlyforfixture --out stream-consumer.apk "$out/aligned.apk"
"$bt/apksigner" verify --verbose stream-consumer.apk
