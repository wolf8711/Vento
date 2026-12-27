# Xray Android 0.33 TEST — source-bound native flow witness

Experimental candidate from exact 0.32, not release. Android Network identity
and readiness alone are not proof of kernel routing. For protected app
operations (manual/auto HTTPS, GET/HEAD, active subscription refresh and
authenticated LAN egress), each numeric TCP socket explicitly binds the
current own VPN Network AND its TUN local source address, then waits for the
exact protocol/source address/source port/destination address/destination port
on the pinned libXray managed TUN handler's pre-routing flow admission callback.
Generation-local pending tuples never persist and no route or tuple is logged.
Only after the native flow witness is seen may the caller send DNS query bytes,
TLS handshake or application bytes. Source-bound TCP DNS via the configured
numeric DNS endpoints, no Android resolver or platform URLConnection for
protected app traffic. TCP SYN metadata may still exist before witness; do
not represent this as protecting every OS or third-party application packet.

Existing UI selects TUN-ready before health; no false HTTPS on mere Network
identity. Protected HTTPS GET/HEAD uses standard TLS trust/hostname verification
and bounded HTTP/1.1 framing, no automatic redirects or connection reuse.
Subscription existing same-origin redirect/header/body policy preserved;
direct physical import remains only when disconnected. Conservative allowlist
single audited proxy or normalized all-proxy balancer with blackhole default;
unknown/chained policies keep manual TUN available but protected proof and
refresh unavailable rather than take an unverified route. LAN remains only
single audited proxy; exact generation owner and native state monitor preserved.
Protected LAN ingress socket marks remain as 0.32, never destination socket.

Prior 0.32 AOSP API29 and API33/36 LAN results retained; Google API29 local
hairpin failure known. New controlled TCP DNS peer and TLS proof fixtures,
exact APK repeated closed endpoint checks, native/task/tile/widget regressions.
No release signing continuity, physical LTE/hotspot/paid providers, or guarantee
of first Android system-lockdown transition. Independent OS traffic not proven.
