# Xray Android 0.25 route experiment (not a release)

Base: ed5cd554c5a8cc0e0a513fdf0d2232e4e30f657e. The previous independent-UID observations remain valid and are not replaced by a green app test: [0.24 safety report](https://github.com/wolf8711/Vento/blob/5fda0ee43bbc2a567112cc1859ce542076ca3657/docs/XRAY_ANDROID_024_SAFETY_QA.md).

The Android system's initial lockdown transition is not controlled by an ordinary VPN app. Previously opened IPv6 sockets were observed to send directly after the system option had been configured but before the new TUN became ready. In the tested steady state, live Always-on + Block connections without VPN and a ready dual-stack TUN had no tested direct traffic, including old IPv6 sockets. This is not a universal proof, nor does the Vento app toggle system settings or close other apps' sockets.

0.25 distinguishes public OS flags from an established own VPN route. The UI confirms both only while the live public API and current exact TUN agree. It recommends first-time settings setup with a running TUN and no sensitive networking; the OS may restart the VPN, so wait for confirmation after returning. No guarantee is claimed during the first activation. Direct diagnostics/downloads are also disallowed while a system-started service is waiting and its live public flags may lag.

New explicit subscription refresh while connected: entire HTTPS operation is pinned to the own VPN Network and same session, with route/session/protect validation before each fetch and before saving. No direct fallback after the VPN disappears. Previously stored subscription remains intact on failed or incomplete refresh. Direct import is still manual and disabled while a tunnel/allows-lockdown policy prevents it. Background refresh, ICMP, mass proxy-ping and package updater are not implemented here.

Test plan: a synthetic TLS fixture returns one row via direct physical origin, two distinct rows via the VPN route to a separate host backend, and stalls the next VPN response before its body. Actual UI refresh must preserve the ongoing TUN session, save the two-row VPN response and cancel the stalled fetch after explicit stop without changing the saved snapshot. Independent host request counters must show one physical import and two proxied refresh requests, without an extra physical fallback.

This branch is experimental. It does not update main, or overwrite the separate old Xray package, or the sing-box build. The CI debug signing key is not a durable updater channel; no release artifact is authorized by just a successful application/transport test.
