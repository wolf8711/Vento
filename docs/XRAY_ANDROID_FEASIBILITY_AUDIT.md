# Android Xray feasibility and licensing evidence (2026-12-24)

This is a technical inventory, not a legal clearance or a change to Vento's existing GPL license. The separate laboratory application contains no Vento UI, libbox or paid provider data.

## Runtime evidence

[CI #10](https://github.com/wolf8711/Vento/actions/runs/51605153481) at commit `99e45f89f39045f9a3ace5b8e9ad7df6254daa50`: all jobs green, 21 PASS, FAILURES=0. Source-built libXray commit `6088b4e52f1e65f3e708c4db1ab9998d23fe2d2e`, Xray core `cb0b20ee851d`, Go 1.27.5.

- Android 13 x86_64 emulator: local HTTP transfers using the actual Android VPN TUN interface for VLESS TCP, VLESS XHTTP, TCP REALITY, XHTTP REALITY, XHTTP TLS and Hysteria2 QUIC TLS. Explicit VPN-bound sockets verified source 10.78.0.2; two default-route tests after reconnection also passed.
- Dual-stack: actual IPv6 HTTP over TUN; Android VPN DNS returned both A and AAAA through the local UDP fixture. The fixture restricts traffic to its host-only destinations.
- ARM64 and x86_64 native binaries built and included in a single isolated APK; ARM64 ELF header verified AArch64. ARM64 execution on physical Android, actual LTE and paid-provider subscriptions remain untested.
- The official AAR initially could not read TUN; source-bound wrapper Setter explicitly sets the Go runtime environment before starting the core. No core source reimplementation.
- Not a distribution APK; no actual Vento application migration, full route/leak testing, full protocol matrix, or performance equivalence established. TUIC and Hysteria v1 were not established as supported.

## Actual ARM64 module inventory

[CI artifact](https://github.com/wolf8711/Vento/actions/runs/51605153481/artifacts/17775823227): `arm64-buildinfo.log` from `go version -m` on the actual native .so, Android-target package closure in `arm64-packages.log`, modules and full license evidence in `license-evidence.log`.

The binary lists 52 modules including the generated `gobind` main module; 51 dependency modules, including `libXray` and `golang.org/x/mobile`. The 50-package-module closure is a subset, with generated gobind and mobile accounted for by native metadata. None of the observed module paths are SagerNet sing/sing-box. Root license evidence was obtained for all 51 dependency modules. Direct source check of Go 1.27.5 and gomobile pinned version shows BSD-3-Clause-style license. Embedded data, generated source and native toolchain notices need their own final review.

**Important finding:** `github.com/juju/ratelimit v1.0.2`, imported directly by REALITY, is LGPL-3.0 with a special explicit static/dynamic linking exception. The exception waives particular combined-work source/relink and installation-information requirements, not all LGPL duties. Preserve the LGPL/GPL license notices and comply with the remaining conditions, including restrictions on forbidding modification/reverse engineering for debugging library modifications; verify the obligations for the library itself. [Exact license](https://github.com/juju/ratelimit/blob/v1.0.2/LICENSE). Do not advertise a GPL/LGPL-free binary.

Module-level license groups from observed texts (not final per-file SPDX adjudication):

- MPL-2.0: Xray-core, REALITY (also upstream Go BSD notice), gopher-luar. [Mozilla MPL FAQ](https://www.mozilla.org/en-US/MPL/2.0/FAQ/), [MPL text](https://www.mozilla.org/en-US/MPL/2.0/). MPL-covered files must remain available, including modifications; separate non-MPL source files can have other terms.
- LGPL-3.0 with special exception: juju/ratelimit (above).
- MIT: libXray, apernet/quic-go, klauspost/cpuid/v2, koron/go-ssdp, molecule-man/go-brrr (individual file also MIT OR Apache-2.0 WITH LLVM-exception), pion/dtls/v3, pion/logging, pion/stun/v3, pion/transport/v4, pion/transport/v5, quic-go/qpack, robfig/cron/v3, yuin/gopher-lua, golang.zx2c4.com/wireguard, lukechampine.com/blake3.
- BSD-style: google/uuid, gorilla/websocket, huin/goupnp, libp2p/go-netroute, metacubex/age, metacubex/hkdf, metacubex/hpke, metacubex/mlkem, miekg/dns, refraction-networking/utls, wlynxg/anet, go4.org/netipx, golang.org/x/{crypto,crypto/x509roots/fallback,exp,mobile,net,sync,sys,text}, google.golang.org/protobuf, Go standard library.
- Apache-2.0: jackpal/go-nat-pmp, libp2p/go-nat, pires/go-proxyproto, vishvananda/netlink, vishvananda/netns, google.golang.org/genproto/googleapis/rpc, google.golang.org/grpc.
- Multiple permissive notices: ghodss/yaml (MIT/BSD), klauspost/compress (BSD/MIT/Apache), pelletier/go-toml (MIT/Apache), gopkg.in/yaml.v2 (Apache/MIT).
- Additional embedded assets: protobuf edition defaults, Brotli dictionary (RFC 7932 Appendix A), x509 fallback CA bundle, Xray browser dialer HTML. Review upstream provenance and asset-specific terms before shipment. The observed Xray nested notices include common/http2 BSD and MASQUE connectip MIT.

## Release gate

The current Vento repo's own LICENSE/NOTICE declares combined libbox implementation GPL-3.0. No existing GPL recipient rights are revoked by changing the engine. A future alternative build must exclude libbox and any other GPL-derived code, verify contributor rights and original-code provenance, audit its entire Android dependency graph (not merely the core), fulfill MPL and LGPL-exception obligations and associated notices, and obtain qualified legal review if the intent is proprietary distribution. Do not silently relicense, distribute, or merge into the working Vento branch.

Recommended next technical stage: isolated ARM64 test client with explicit user VPN authorization, actual imported test profiles, full-tunnel IPv4/IPv6/DNS and no-fallback/leak tests, lifecycle and a real Samsung device check. Preserve working Vento.
