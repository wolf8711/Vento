# Xray Android 0.33 TEST — exact source witness evidence

## Trigger and bounded pre-fix audit
The separate sing-box #2114 API30 physical DNS/false proof incident motivated
an audit of analogous Xray Network-only APIs. Xray 0.32 source had
`Network.openConnection` in default/manual health and active subscription,
plus Network DNS/socket binding in LAN egress. That is a plausible risk,
not proof of the same runtime defect. On exact 0.32 APK
`3f0dba07fb532775b94f50e8c3c3eba7fa12a24cee3d85a91cdfba7c7e7c9568`,
[isolated validation audit run 52185958692](https://github.com/wolf8711/Vento/actions/runs/52185958692),
QA-only commit `498d06b2aea399477f6e2a8aff443aff067aa1ca`, both AOSP/default
API30 ([artifact18005773016](https://github.com/wolf8711/Vento/actions/runs/52185958692/artifacts/18005773016))
and Google API API30 ([artifact18006512376](https://github.com/wolf8711/Vento/actions/runs/52185958692/artifacts/18006512376))
showed two actual closed manual TUN starts unverified, AUTO no verified,
no proof DNS or physical proof-target packets in isolated action windows.
Controlled real HTTPS fixture positive passed. Earlier startup DNS was
Android validation, not attributed to the app. No false proof was reproduced
under these Xray fixtures. SHA verified both ZIPs. No user/provider traffic.

## Exact candidate
- Source commit `5281e4c9ba87dbb31fdfccd281b8b61ff9983b95`, tree
  `fe033b26d1d00a470048ec2764d17fc619173b19`, branch
  `experiment/xray-android-033-source-witness`.
- [Build/run 52186873221](https://github.com/wolf8711/Vento/actions/runs/52186873221),
  [runtime ZIP 18005614504](https://github.com/wolf8711/Vento/actions/runs/52186873221/artifacts/18005614504).
  ZIP SHA-256 `db30913b77e4332c55b738ffa886c87f900b8b582d7dfc3f33bb69000958b1a0`
  downloaded and verified.
- Package org.vento.xraylab.safety; versionName 0.33-test / versionCode 34.
  Debug APK 74,010,448 bytes, SHA-256
  `6cd2d0ef618100de3cc9548ffb92df3f9dff3f6620d67aca1b4b394aab36309c`.
  Debug certificate DN C=US, O=Android, CN=Android Debug; SHA-256
  `b0a6af16981f63b4d321be60338947b42b9f4126241a91161092150d25f296aa`.
  This is not stable prior signing identity or a release. ARM64 and x86_64.
  Independent QA probe `ef8111cf7b57ab2e2448f946ff1804b627d914fd42c7da7d1f628d13aa19365c`.

## Route proof change
Pinned libXray's documented pre-routing TUN flow admission callback observes
exact TCP protocol/source IP/source port/destination IP/destination port.
Each app transport socket binds exact current Network plus TUN source,
then requires that generation's exact native witness before sending DNS
query, TLS ClientHello, HTTP request or payload bytes; old generation
pending flows are cleared and tracked sockets closed on cancellation.
TCP DNS uses numeric configured resolvers through that transport; no
platform/system DNS or physical/default fallback for protected app actions.
HTTPS uses standard TLS trust and hostname verification, bounded HTTP/1.1,
no automatic redirects, and existing same-origin subscription redirect policy.
Protected subscription refresh, manual GET/HEAD, default/manual and AUTO
health and LAN destination connect/DNS use the same guarded lease. LAN
ingress protection stays separately constrained to local same-subnet sockets.
Disconnected explicit direct subscription import/ping is not mislabeled as
protected. Unknown/chained/direct/ambiguous proxy policy is not allowed
to carry protected app proof/refresh; manual TUN still available with
explicit unverified status. Canonical normalized all-proxy balancer with
blackhole default accepted; LAN still strictly single audited proxy.

## Exact API30 closed proof and positive selected proxy
All artifacts SHA-verified, exact APK hash matches, validation hostname
separately configured while network off and rebooted.
- [AOSP/default API30 artifact18007531432](https://github.com/wolf8711/Vento/actions/runs/52186873221/artifacts/18007531432),
  ZIP SHA-256 `61a0b862aadcd007d1df836451bfbf65e10a5acb10e0a7c5e11364fcdfe56bf8`.
- [Google API API30 artifact18007865550](https://github.com/wolf8711/Vento/actions/runs/52186873221/artifacts/18007865550),
  ZIP SHA-256 `9ebb2f87f00c4e091b0e14193d8f4b82d15fa343f61f200eab7d4b826ea1957c`.

Per image: two actual Activity manual start actions on selected loopback
VLESS endpoint with no guest TCP or TCP6 listener, real TUN observed,
eventual foreground **unverified**, AUTO against two closed endpoints
did not verify, observed real TUN during attempts; physical proof-domain
baseline DNS zero, host observer zero matching query in action windows,
filtered PCAP proof-window records zero. Captures contain pre-baseline
validation traffic (not attributed to app). Positive same APK actual
controlled TLS session used hostname lan-vpn.test via TCP DNS two actual
peer accepts, actual peer destination 93.184.216.34:18456 and HTTP204.
Embedded test requires native flow and protected DNS diagnostics before
verified result; fixture maps destination to local controlled TLS server,
not contact the real numeric public destination.

Timing: 0.32 baseline host action-window-to-observed TUN ~2.1s, negative
health exhausted ~41–43s after TUN; 0.33 host action-window-to-TUN ~2.07–2.14s
(includes UI discovery overhead, not pure click latency), negative health
settled ~5.64–5.80s after TUN. Native34 instrumented dead manual TUN ready
904ms. TUN remains active while background proof runs; not blocked on
HTTPS. Synthetic emulator measurements, not real LTE or paid server speed.

## Native, LAN and UI regressions
All exact APK artifact ZIPs SHA verified:
| Runtime/fixture | Artifact | Result |
|---|---:|---|
| Android14 native/user app | 18008045208 | 21+38 checks, all pass; actual HEAD /auto204 HTTP204 peer; manual proper TUN/unverified; actual direct initial import=1 and VPN updates=2, active refresh cancellation/snapshot preserved, no later direct request |
| Android14 virtual WiFi/cellular AUTO | 18008045208 | both actual categories and protected TCP DNS/TLS204; side-by-side preservation |
| Android10 AOSP LAN | 18007545935 | 7 auth/parser negatives, 2 actual TLS, TCP DNS, 3 held stream teardown, no auto restart, rotated password, 5 peer accepts, zero direct target |
| Android13 LAN | 18006418028 | same |
| Android16 LAN | 18006558023 | same |
| API29 tile | 18006149327 | 2 real cycles, forged blocked, false HTTPS 0 |
| API33 tile | 18007695116 | same |
| API36 tile | 18006897305 | same |
| API29 small/large widget | 18006543016 | 2 real cycles, forged blocked, false HTTPS 0 |
| API33 small/large widget | 18005899442 | same |
| API36 initial widget QA | 18006737239 | pre-consent malformed UIAutomator XML, no interaction/product proof |
| API36 exact widget retry | 18006404277 | same exact APK+probe, 2 real cycles, forged blocked, false HTTPS 0, native start/stop labels each 2, rejected legitimate 0 |

Original run 12 jobs green / 1 QA red. Exact same existing APK and probe
[QA-only retry run 52188233437](https://github.com/wolf8711/Vento/actions/runs/52188233437)
with source `88d390a9ab7343fe1a35e534290c2095bdd1960e` fixes only transient
widget consent XML retry; artifact SHA
`05ea5aa24cc7c5e9df89c98942b13ac8f264f34a8c504e16fe021480f6d58d97`.
All twelve widget/tile real cycles verified across those exact artifacts.
Google API29 local LAN hairpin issue documented in 0.32 (not retested as
pass for 0.33); AOSP API29 success is real but not every Android10 device.

## Limits
No claim of leak-free first Android lockdown activation or all OS/other-app
traffic. Source-bound TCP handshake/SYN metadata may be emitted before
witness; application DNS/TLS/HTTP payload requires witness. Filtered PCAP
covered observed proof-domain DNS and proof-target 443 packets, not every
numeric resolver TCP SYN or arbitrary public destination. No physical
second phone/hotspot/LTE/paid subscription tests; provider chains remain
explicitly unverified for protected app proof until audited. HTTP framing
tested with controlled successful HEAD and refresh; untested provider
variants are not asserted supported. Release and stable signing continuity
remain unavailable; no main merge or distribution.
