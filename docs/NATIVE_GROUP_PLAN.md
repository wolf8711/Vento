# Staged native group plan
Pinned sing-box-lx 1.14.7-lx.48 Linux release (archive SHA256
970058caee536ccf6203b4a9dcaede68908f831db481db1492e05bc0971667bf) was
exercised in [isolated CI](https://github.com/wolf8711/Vento/actions/runs/52332459197).
Two real loopback SOCKS peers verified fastest and ordered failover under
failure/recovery, and 12 distinct TCP connections alternated equally in the
balancer. All three all-down tests observed no connection at the direct canary.
This is Linux headless TCP evidence, not Android TUN, UDP, DNS or LTE evidence.

NativeProviderGroupPlan is an unconnected staging builder for generated flat
single-source configurations. It retains identical user/provider DNS and routing,
rejects per-member policy differences, endpoint/chained/MUX/XHTTP groups and
ambiguous identity membership, and never puts direct in the group. The existing
single-member route proof continues to reject its output deliberately.
The plan's fixed health URL/interval is not a faithful translation for arbitrary
provider custom policy. Preserve and validate exact format-specific semantics
before exposing a native mode in the UI. Next: prove actual per-flow leaf and
source binding (including DNS and UDP), health failure/recovery, no-direct
protection across native Android TUN, and only then wire it into app lifecycle.
No APK from this staging step is a product release.

## Android TUN evidence and next gate (28 December)
[Run 52357026059](https://github.com/wolf8711/Vento/actions/runs/52357026059)
passed the isolated Android 13 native TUN fixture for all three modes:
51 exact TUN-bound TLS flows, six direct before/after controls, no direct
canary accept during the test tunnels. The same Android VPN Network remained
active through each mode's peer failure and recovery. No real LTE/provider,
UDP/IPv6/DNS testing or app lifecycle group integration was established.
The added terminal-connection gate compares the native command stream's exact
closed-flow tuple, chain and picked member with the independent TLS host nonce.
The pinned source records actual per-connection picks for round-robin, but
least-test/failover may expose initial selection rather than the retry leaf.
Do not use the reported leaf for a product security claim until the gate is
verified, including fallback and recovery. Never weaken the single-member proof.
