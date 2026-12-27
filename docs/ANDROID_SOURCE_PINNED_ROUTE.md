# Android full-route proof (source + native flow)

The Android VPN Network handle is necessary but not sufficient. In exact build
2114/API30, a closed local SOCKS endpoint returned a false HTTPS proof while
physical DNS was observed during startup. Therefore a protected request now
uses the exact native generation, an address assigned to this TUN, and a
native TUN owner-lookup witness for the matching TCP tuple. The TCP connection
cannot send application payload without the witness. DNS is a bounded TCP
query to the configured virtual resolver inside this TUN; no Android/global
hostname fallback is used. Only destinations whose effective proxy routing is
unambiguous are eligible. If source address, DNS endpoint, witness or exact
generation is unavailable, the route proof fails closed: manual TUN remains
active but unverified, strict AUTO cannot report a verified connection.

Active VPN updates/subscriptions, explicit active HTTPS/speed diagnostics and
LAN proxy CONNECT sockets use the same pinned transport, not Network.openConnection.
Protected subscription updates require a verified active lease; while Vento
is off the existing system-network behavior is unchanged. LAN inbound socket
protection is intentionally separate from upstream pinned sockets.

No guarantee is made about arbitrary third-party app traffic before Android
system lockdown is established; this change prevents Vento's own route proof
and protected requests from silently treating an ambiguous source as verified.

## Active ping HTTP method

A real HEAD request to the GET-only `/cdn-cgi/trace` can return HTTP 404 even when the pinned VPN is healthy. Active HEAD now uses `https://www.gstatic.com/generate_204`; GET retains the trace endpoint. The exact same source-bound DNS, native flow witness, lease checks and no-retry policy apply to both methods. A successful method-specific probe only proves the measured route, not every server or app.
