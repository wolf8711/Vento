package com.vento.vpn.platform

import org.json.JSONArray
import org.json.JSONObject

/**
 * Only simple, independently dialled outbounds are combined. Each authenticated
 * loopback inlet gets exactly one candidate, including its DNS detour. The
 * unmatched route is blocked, never routed through another candidate or direct.
 */
internal object VentoMethodBatchConfig {
    const val MAX_PARALLEL = 4
    private val eligibleTypes = setOf("socks", "http", "vless", "vmess", "trojan", "shadowsocks")

    fun eligible(raw: String): Boolean = runCatching {
        val root = JSONObject(raw)
        val outbounds = root.getJSONArray("outbounds")
        val proxy = outbounds.getJSONObject(0)
        val direct = outbounds.getJSONObject(1)
        val dns = root.getJSONObject("dns")
        val servers = dns.getJSONArray("servers")
        outbounds.length() == 2 && proxy.optString("tag") == "proxy" &&
            proxy.optString("type") in eligibleTypes && !proxy.optString("server").isBlank() &&
            !proxy.has("detour") && !proxy.has("plugin") && !proxy.has("plugin_opts") &&
            proxy.optJSONObject("transport")?.optString("type") != "xhttp" &&
            proxy.optJSONObject("multiplex")?.optBoolean("enabled") != true &&
            (!proxy.has("domain_resolver") || proxy.optString("domain_resolver") == "bootstrap-dns") &&
            direct.optString("tag") == "direct" && direct.optString("type") == "direct" &&
            (root.optJSONArray("endpoints")?.length() ?: 0) == 0 &&
            root.optJSONArray("inbounds")?.length() == 0 && !root.has("experimental") &&
            !root.getJSONObject("route").has("rule_set") &&
            !dns.has("rules") && servers.length() == 2 &&
            servers.getJSONObject(0).optString("tag") == "bootstrap-dns" &&
            servers.getJSONObject(0).optString("type") == "local" &&
            servers.getJSONObject(1).optString("tag") == "remote-dns" &&
            servers.getJSONObject(1).optString("detour") == "proxy" &&
            servers.getJSONObject(1).optString("server") == "1.1.1.1" &&
            dns.optString("final") == "remote-dns"
    }.getOrDefault(false)

    fun create(rawConfigs: List<String>, inlets: List<JSONObject>): String {
        require(rawConfigs.size in 2..MAX_PARALLEL && rawConfigs.size == inlets.size)
        require(rawConfigs.all(::eligible))
        require(inlets.map { it.getString("tag") }.distinct().size == inlets.size)
        require(inlets.map { it.getInt("listen_port") }.distinct().size == inlets.size)
        require(inlets.all { it.optString("type") == "http" && it.optString("listen") == "127.0.0.1" &&
            it.optJSONArray("users")?.length() == 1 })
        val first = JSONObject(rawConfigs.first())
        val firstDns = first.getJSONObject("dns")
        val bootstrap = firstDns.getJSONArray("servers").getJSONObject(0)
        val strategy = firstDns.optString("strategy", "prefer_ipv4")
        // The fallback DNS transport has no network dialer. An unmatched DNS
        // rule is also explicitly rejected, even if a future route invokes it.
        val dnsServers = JSONArray().put(bootstrap)
            .put(JSONObject().put("type", "hosts").put("tag", "method-deny-dns"))
        val outbounds = JSONArray().put(JSONObject().put("type", "block").put("tag", "method-block"))
        val rules = JSONArray()
        val dnsRules = JSONArray()
        rawConfigs.forEachIndexed { index, raw ->
            val config = JSONObject(raw)
            val dns = config.getJSONObject("dns")
            require(dns.optString("strategy", "prefer_ipv4") == strategy)
            require(dns.getJSONArray("servers").getJSONObject(0).toString() == bootstrap.toString())
            val outboundTag = "method-out-$index"
            val dnsTag = "method-dns-$index"
            val inboundTag = inlets[index].getString("tag")
            val proxy = config.getJSONArray("outbounds").getJSONObject(0)
                .put("tag", outboundTag)
                // Physical DNS is limited to resolving the upstream proxy host;
                // never the tested HTTPS destination.
                .put("domain_resolver", "bootstrap-dns")
            outbounds.put(proxy)
            val remoteDns = dns.getJSONArray("servers").getJSONObject(1)
                .put("tag", dnsTag).put("detour", outboundTag)
            dnsServers.put(remoteDns)
            rules.put(JSONObject().put("inbound", JSONArray().put(inboundTag))
                .put("network", "tcp").put("action", "route").put("outbound", outboundTag))
            dnsRules.put(JSONObject().put("inbound", JSONArray().put(inboundTag))
                .put("action", "route").put("server", dnsTag))
        }
        // Each candidate has a separate resolver detour. Disable shared cache
        // so an answer from one server cannot serve a different candidate.
        dnsRules.put(JSONObject().put("action", "reject"))
        val dns = JSONObject().put("servers", dnsServers).put("rules", dnsRules)
            .put("final", "method-deny-dns").put("strategy", strategy).put("disable_cache", true)
        val route = JSONObject().put("auto_detect_interface", true).put("rules", rules)
            .put("final", "method-block")
        return JSONObject().put("log", first.getJSONObject("log")).put("dns", dns)
            .put("inbounds", JSONArray(inlets)).put("outbounds", outbounds).put("route", route).toString()
    }
}
