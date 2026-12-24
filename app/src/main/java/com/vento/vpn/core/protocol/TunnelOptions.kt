package com.vento.vpn.core.protocol

import org.json.JSONArray
import org.json.JSONObject

/** User overrides are applied after import so the provider's routes and resolver survive. */
internal data class TunnelOptions(
    val mtu: Int = 1500,
    val dnsStrategy: String? = null,
    val blockUdp443: Boolean = false,
    val multiplex: Boolean = false,
    val fragmentTls: Boolean = false
) {
    fun applyTo(config: String): String {
        if (this == TunnelOptions()) return config
        val root = JSONObject(config)
        val inbounds = root.getJSONArray("inbounds")
        for (i in 0 until inbounds.length()) {
            val inbound = inbounds.getJSONObject(i)
            if (inbound.optString("type") == "tun") inbound.put("mtu", mtu.coerceIn(1280, 9000))
        }
        if (dnsStrategy in strategies) root.getJSONObject("dns").put("strategy", dnsStrategy)
        if (blockUdp443) {
            val route = root.getJSONObject("route")
            val previous = route.optJSONArray("rules") ?: JSONArray()
            // JSONArray.put(0, ...) replaces rule zero. Prepend without losing a CIDR or provider rule.
            val rules = JSONArray().put(JSONObject().put("network", "udp")
                .put("port", JSONArray().put(443)).put("action", "reject"))
            for (i in 0 until previous.length()) rules.put(previous.get(i))
            route.put("rules", rules)
        }
        val outbounds = root.getJSONArray("outbounds")
        for (i in 0 until outbounds.length()) {
            val outbound = outbounds.getJSONObject(i)
            if (outbound.optString("tag") != "proxy") continue
            val type = outbound.optString("type")
            val transport = outbound.optJSONObject("transport")?.optString("type")
            if (fragmentTls && type in setOf("vless", "vmess", "trojan", "http")) {
                outbound.optJSONObject("tls")?.takeIf { it.optBoolean("enabled") }?.put("record_fragment", true)
            }
            if (multiplex && type in setOf("vless", "vmess", "trojan", "shadowsocks") &&
                outbound.optString("flow").isBlank() && transport != "xhttp") {
                outbound.put("multiplex", JSONObject().put("enabled", true).put("protocol", "h2mux")
                    .put("max_connections", 4).put("min_streams", 4))
            }
        }
        return root.toString()
    }

    companion object {
        val strategies = setOf("prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only")
    }
}
