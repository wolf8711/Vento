# Next gate: existing TCP sockets through policy and group transitions

This adds an independent host-only fixture on reserved ports 38104/38114/38124
for DIRECT/A/B on IPv4 and IPv6 loopback. It frames up to 16 exact 32-hex nonce
messages per accepted socket, logs every accept, frame, partial/invalid data and
close with connection ID; no outside traffic. The strict verifier requires
exact planned consumer attempts and independent host origin matches, one
actual connection per positively witnessed logical session, no extra accepts,
no missing or duplicate/nonplanned host payloads, and closed streams. A timeout
with missing instrumentation is not sufficient. Host test and verifier run
locally, not yet in an Android TUN or actual Windows network. Existing stable
lockdown CI scripts remain untouched.

Next implement a separate ordinary-UID consumer instrumentation in a disposable
emulator: use the same Java Socket instance throughout each old-socket sequence,
no Network binding, no protect, no reopen after IO failures. Use local
instrumentation IPC only to coordinate exact phases, never grant permission or
network exemption to consumer. The harness must prove stable direct positive
controls, policy ON readback and phase acknowledgement before each attempt,
keeping the same process, socket and sequence. Probe both previously established
direct sockets after policy ON, then new VPN-routed sockets under active A,
peer A down while B committed, both down, park while DPM ON, and explicit OFF
with fresh direct controls. Record attempted writes and bounded IO_FAIL (not a
synthetic result), actual source tuple, connection ID, and independently
recorded host frame or explicit absence. Include concurrent fresh sockets and
UDP/raw DNS alongside established TCP in a separate phase; do not infer UDP
from TCP. If old socket closes, still attempt and record on that same object
rather than silently reconnecting. Use separate exact planned nonces for each
phase/family/socket, verify stable-policy brackets, actual consumer UID and no
exemptions. Any dual-stack route ambiguity or missing IPv6 positive control
must fail or remain unverified; IPv6 loopback test alone is not Android IPv6
routing. Extend isolated proxy only to explicit test ports/destinations and
observe IPv6 actual upstream attribution, never direct fallback. No delivery
or production claim until actual staged CI and product integration tests pass.

## First actual emulator test candidate

The new separate `qa/native-group-established` workflow consumes the exact
prior successful experimental AAR artifacts from CI 52485423763 (source,
patch, build recipe, archive, provenance and SHA256SUMS verified). It does not
re-run the earlier stable short-lived canary baseline. It builds a test-only
consumer that retains exactly one Java Socket object per session and accepts
bounded nonce-correlated control requests via local emulator broadcasts. No
service/exemption privileges. The isolated test has 16 ordered IPv4 attempts:
8 successful, 8 blocked, 4 distinct positively witnessed sessions. IPv6 host
listener works locally, but this first Android matrix intentionally tests IPv4
only; do not claim IPv6 or simultaneous activation-edge protection. The host
retains connection IDs and tests any unexpected accept, partial/invalid frame
or nonce as failure. The controller checks independent UIDs, PID, source port,
DPM policy and native leaf TLS witnesses; readbacks bracket locked phases.
The host only accepts the reserved additional IPv4 stream port. All three
previous stable fixture CI emulator jobs succeeded. Earlier intermittent
UDP/TLS failures remain unresolved; this stage does not test UDP continuity.
Local generated-host acceptance/withdrawal test passes plus exact stream
oracle and ordered-policy oracle with negative fixtures. Android compilation,
execution and actual route evidence still required.
