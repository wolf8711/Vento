package com.vento.vpn.platform

import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.diagnostics.NativeLogPolicy
import com.vento.vpn.core.protocol.ProtocolSingBoxConfig
import org.json.JSONArray
import org.json.JSONObject

/**
 * Builds a headless sing-box configuration for outbound URL tests.
 *
 * The production protocol builders remain the single source of truth for
 * credentials, TLS, transports and protocol-specific options. This adapter
 * removes device-facing listeners/TUN only; it does not rewrite the proxy
 * outbound or disable TLS verification.
 */
internal object VentoProbeConfig {
    const val OUTBOUND_TAG = "proxy"

    fun create(profile: VpnProfile, runtimePolicy: String? = null, detailedLogging: Boolean = false,
               options: com.vento.vpn.core.protocol.TunnelOptions = com.vento.vpn.core.protocol.TunnelOptions()): String {
        val root = JSONObject(options.applyTo(
            ProtocolSingBoxConfig.create(
                profile = profile,
                fullRoute = false,
                runtimePolicy = runtimePolicy
            )
        ))

        // Headless short tests do not need per-packet debug output either.
        NativeLogPolicy.applyTo(root, detailed = detailedLogging)

        // A probe must never create a VPN interface or bind a local proxy port.
        root.put("inbounds", JSONArray())

        // URLTest operates directly against the selected outbound. Keep the
        // normal proxy route and bootstrap DNS configuration from the builder.
        val route = root.optJSONObject("route") ?: JSONObject()
        route.put("final", OUTBOUND_TAG)
        route.remove("rules")
        route.put("auto_detect_interface", true)
        root.put("route", route)

        // Guard the invariant explicitly: no TUN or local listener may sneak
        // back into the probe if a production config gains another inbound.
        check(root.getJSONArray("inbounds").length() == 0) {
            "Probe configuration must not contain inbounds"
        }
        check(root.getJSONArray("outbounds").let { outbounds ->
            (0 until outbounds.length()).any {
                outbounds.getJSONObject(it).optString("tag") == OUTBOUND_TAG
            } || root.optJSONArray("endpoints")?.let { endpoints ->
                (0 until endpoints.length()).any {
                    endpoints.getJSONObject(it).optString("tag") == OUTBOUND_TAG
                }
            } == true
        }) { "Probe configuration has no proxy outbound/endpoint" }

        return root.toString()
    }
}
