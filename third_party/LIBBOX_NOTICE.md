# libbox / sing-box notice

Vento packages a **local** Android binding AAR:

```
app/libs/libbox-1.14.7-lx.48.aar
```

This is **not** declared as a Maven coordinate such as
`com.github.singbox-android:libbox:1.14.7`. The checked-in file is the specific
build `1.14.7-lx.48`.

## License obligations

According to the project's current dependency notes, this distribution is
**GPL-3.0**. Anyone who distributes Vento binaries that embed this AAR must:

1. Include the GPL-3.0 license text and this notice.
2. Provide or offer Corresponding Source for the combined work as required by GPL-3.0.
3. Preserve copyright and license notices from upstream.

## Update checklist

When replacing the AAR:

1. Confirm ABI contents (currently release targets `arm64-v8a`).
2. Confirm Java/Kotlin API surface used by `SingBoxEngine` / `VentoLibboxRuntime`.
3. Re-run unit tests and a physical-device full-route connectivity check.
4. Refresh LICENSE / NOTICE / this file with the matching upstream revision.
