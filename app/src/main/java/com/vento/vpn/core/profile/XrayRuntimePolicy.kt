package com.vento.vpn.core.profile

import org.json.JSONArray
import org.json.JSONObject

/**
 * Converts the routing and DNS subset used by Xray exports into sing-box route
 * and DNS fragments. Unknown geosite/geoip references are skipped explicitly;
 * they are never emitted as invalid sing-box rules.
 */
object XrayRuntimePolicy {
    data class Converted(val dns: JSONObject, val routeRules: JSONArray, val skipped: List<String>, val ruleSets: JSONArray = JSONArray())

    /**
     * Xray allows a scalar or comma-separated expression ("53,443,1000-2000").
     * sing-box expects integer port values and colon-delimited port ranges.
     * Normalize both newly imported rules and policies saved by older builds.
     */
    private fun normalizePortFields(rule: JSONObject, exactKey: String, rangeKey: String) {
        if (!rule.has(exactKey) && !rule.has(rangeKey)) return
        val ports = linkedSetOf<Int>()
        val ranges = linkedSetOf<String>()
        fun port(value: String): Int = value.trim().toIntOrNull()
            ?.takeIf { it in 0..65535 } ?: throw IllegalArgumentException("Некорректный диапазон портов")
        fun token(value: String) {
            val part = value.trim()
            require(part.isNotEmpty()) { "Пустой порт маршрута" }
            val separator = if (part.contains(':')) ':' else '-'
            if (part.contains(separator)) {
                val fields = part.split(separator)
                require(fields.size == 2) { "Некорректный диапазон портов" }
                // sing-box also supports open intervals. Xray's closed intervals
                // become colon-delimited, without expanding them into thousands of ports.
                val low = fields[0].trim().takeIf(String::isNotEmpty)?.let(::port)
                val high = fields[1].trim().takeIf(String::isNotEmpty)?.let(::port)
                require(low != null || high != null) { "Пустой диапазон портов" }
                require(low == null || high == null || low <= high) { "Некорректный диапазон портов" }
                if (separator == '-') require(low != null && high != null) { "Некорректный диапазон Xray" }
                ranges += "${low ?: ""}:${high ?: ""}"
            } else ports += port(part)
        }
        fun collect(value: Any?) {
            when (value) {
                is JSONArray -> {
                    require(value.length() > 0) { "Пустой список портов" }
                    for (i in 0 until value.length()) collect(value.opt(i))
                }
                is String -> value.split(',').forEach(::token)
                is Number -> token(value.toString())
                else -> throw IllegalArgumentException("Некорректный тип порта маршрута")
            }
        }
        if (rule.has(exactKey)) collect(rule.opt(exactKey))
        if (rule.has(rangeKey)) collect(rule.opt(rangeKey))
        rule.remove(exactKey)
        rule.remove(rangeKey)
        if (ports.isNotEmpty()) rule.put(exactKey, JSONArray(ports.toList()))
        if (ranges.isNotEmpty()) rule.put(rangeKey, JSONArray(ranges.toList()))
    }

    private fun normalizeNetwork(rule: JSONObject) {
        if (!rule.has("network")) return
        val raw = rule.opt("network")
        val networks = when (raw) {
            is String -> raw.split(',')
            is JSONArray -> (0 until raw.length()).map { raw.optString(it) }
            else -> throw IllegalArgumentException("Некорректный тип сети маршрута")
        }.map { it.trim().lowercase() }.distinct()
        require(networks.isNotEmpty() && networks.all { it in setOf("tcp", "udp", "icmp") }) { "Некорректный тип сети маршрута" }
        rule.put("network", JSONArray(networks))
    }

    private fun normalizeStoredRule(source: JSONObject): JSONObject = JSONObject(source.toString()).apply {
        normalizePortFields(this, "port", "port_range")
        normalizePortFields(this, "source_port", "source_port_range")
        normalizeNetwork(this)
        optJSONArray("rules")?.let { children ->
            val converted = JSONArray()
            for (i in 0 until children.length()) converted.put(normalizeStoredRule(children.getJSONObject(i)))
            put("rules", converted)
        }
    }

    fun parse(root: JSONObject): Converted {
        val skipped = linkedSetOf<String>()
        val dnsOut = JSONObject()
        val dnsRules = JSONArray()
        val servers = JSONArray()
        val dns = root.optJSONObject("dns")
        val sourceServers = dns?.optJSONArray("servers") ?: JSONArray()
        var defaultServerTag: String? = null
        for (i in 0 until sourceServers.length()) {
            val item = sourceServers.opt(i)
            val address = when (item) {
                is String -> item
                is JSONObject -> item.optString("address")
                else -> ""
            }.trim()
            if (address.isBlank()) continue
            val normalized = address.removePrefix("https://").removePrefix("http://").substringBefore('/')
            val host = normalized.substringBeforeLast(':').takeIf { normalized.count { ch -> ch == ':' } == 1 }
                ?: normalized
            val port = normalized.substringAfterLast(':', "").toIntOrNull()?.takeIf { it in 1..65535 } ?: 53
            val tag = "xray-dns-$i"
            val dnsServer = when (host) {
                "1.1.1.1" -> JSONObject().put("type", "https").put("tag", tag)
                    .put("server", host).put("server_port", 443).put("path", "/dns-query")
                    .put("tls", JSONObject().put("enabled", true).put("server_name", "cloudflare-dns.com"))
                    .put("detour", "proxy")
                "94.140.14.14", "94.140.15.15" -> JSONObject().put("type", "https").put("tag", tag)
                    .put("server", host).put("server_port", 443).put("path", "/dns-query")
                    .put("tls", JSONObject().put("enabled", true).put("server_name", "dns.adguard-dns.com"))
                    .put("detour", "proxy")
                else -> JSONObject().put("type", "udp").put("tag", tag)
                    .put("server", host).put("server_port", port).put("detour", "proxy")
            }
            servers.put(dnsServer)
            val domains = (item as? JSONObject)?.optJSONArray("domains") ?: JSONArray()
            if (domains.length() == 0 && defaultServerTag == null) defaultServerTag = tag
            val domainRule = JSONObject()
            val suffixes = JSONArray()
            val exact = JSONArray()
            val regexes = JSONArray()
            for (j in 0 until domains.length()) {
                val value = domains.optString(j).trim()
                when {
                    value.startsWith("domain:") -> suffixes.put(value.removePrefix("domain:"))
                    value.startsWith("full:") -> exact.put(value.removePrefix("full:"))
                    value.startsWith("regexp:") -> regexes.put(value.removePrefix("regexp:"))
                    value.startsWith("geosite:") -> skipped += "dns.geosite"
                    value.isNotBlank() -> suffixes.put(value)
                }
            }
            if (suffixes.length() > 0) domainRule.put("domain_suffix", suffixes)
            if (exact.length() > 0) domainRule.put("domain", exact)
            if (regexes.length() > 0) domainRule.put("domain_regex", regexes)
            if (domainRule.length() > 0) {
                domainRule.put("action", "route").put("server", tag)
                dnsRules.put(domainRule)
            }
        }
        val strategy = dns?.optString("queryStrategy").orEmpty()
        val singBoxStrategy = when (strategy.lowercase()) {
            "useipv4" -> "ipv4_only"
            "useipv6" -> "ipv6_only"
            "useip" -> "prefer_ipv4"
            else -> null
        }
        if (singBoxStrategy != null) dnsOut.put("strategy", singBoxStrategy)
        if (servers.length() > 0) dnsOut.put("servers", servers)
        if (dnsRules.length() > 0) dnsOut.put("rules", dnsRules)
        defaultServerTag?.let { dnsOut.put("final", it) }

        val routeRules = JSONArray()
        val ruleSets = JSONArray()
        val routing = root.optJSONObject("routing")
        routing?.optString("domainStrategy")?.takeIf(String::isNotBlank)?.let {
            skipped += "routing.domainStrategy:$it (no direct sing-box 1.14 equivalent)"
        }
        val sourceRules = routing?.optJSONArray("rules") ?: JSONArray()
        for (i in 0 until sourceRules.length()) {
            val source = sourceRules.optJSONObject(i) ?: continue
            val rule = JSONObject()
            val domains = source.optJSONArray("domain") ?: JSONArray()
            val suffixes = JSONArray()
            val exact = JSONArray()
            val regexes = JSONArray()
            for (j in 0 until domains.length()) {
                val value = domains.optString(j).trim()
                when {
                    value.startsWith("domain:") -> suffixes.put(value.removePrefix("domain:"))
                    value.startsWith("full:") -> exact.put(value.removePrefix("full:"))
                    value.startsWith("regexp:") -> regexes.put(value.removePrefix("regexp:"))
                    value.startsWith("geosite:") -> {
                        val code = value.removePrefix("geosite:")
                        if (code == "category-ru") {
                            val tag = "xray-geosite-category-ru"
                            suffixes.put("__RULESET__:$tag")
                            if ((0 until ruleSets.length()).none { ruleSets.optJSONObject(it)?.optString("tag") == tag }) {
                                ruleSets.put(JSONObject().put("type", "remote").put("tag", tag).put("format", "binary")
                                    .put("url", "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs")
                                     .put("download_detour", "proxy"))
                            }
                        } else skipped += "routing.geosite:$code"
                    }
                    value.isNotBlank() -> suffixes.put(value)
                }
            }
            val ruleSetTags = JSONArray()
            for (j in 0 until suffixes.length()) {
                val value = suffixes.optString(j)
                if (value.startsWith("__RULESET__:")) ruleSetTags.put(value.removePrefix("__RULESET__:"))
                else rule.put("domain_suffix", (rule.optJSONArray("domain_suffix") ?: JSONArray()).put(value))
            }
            if (ruleSetTags.length() > 0) rule.put("rule_set", ruleSetTags)
            if (exact.length() > 0) rule.put("domain", exact)
            if (regexes.length() > 0) rule.put("domain_regex", regexes)

            val ips = source.optJSONArray("ip") ?: JSONArray()
            val cidrs = JSONArray()
            for (j in 0 until ips.length()) {
                val value = ips.optString(j).trim()
                if (value.startsWith("geoip:")) {
                    val code = value.removePrefix("geoip:")
                    if (code == "ru") {
                        val tag = "xray-geoip-ru"
                        if ((0 until ruleSets.length()).none { ruleSets.optJSONObject(it)?.optString("tag") == tag }) {
                            ruleSets.put(JSONObject().put("type", "remote").put("tag", tag).put("format", "binary")
                                .put("url", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs")
                                .put("download_detour", "proxy"))
                        }
                        cidrs.put("__RULESET__:$tag")
                    } else skipped += "routing.geoip:$code"
                }
                else if (value.contains('/') || value.matches(Regex("""\d{1,3}(\.\d{1,3}){3}"""))) {
                    cidrs.put(if (value.contains('/')) value else "$value/32")
                } else if (value.isNotBlank()) skipped += "routing.ip"
            }
            val ipRuleSets = JSONArray()
            val literalCidrs = JSONArray()
            for (j in 0 until cidrs.length()) {
                val value = cidrs.optString(j)
                if (value.startsWith("__RULESET__:")) ipRuleSets.put(value.removePrefix("__RULESET__:"))
                else literalCidrs.put(value)
            }
            if (literalCidrs.length() > 0) rule.put("ip_cidr", literalCidrs)
            if (ipRuleSets.length() > 0) {
                val existing = rule.optJSONArray("rule_set") ?: JSONArray()
                for (j in 0 until ipRuleSets.length()) existing.put(ipRuleSets.get(j))
                rule.put("rule_set", existing)
            }

            source.optJSONArray("protocol")?.let { values ->
                val supported = JSONArray()
                for (j in 0 until values.length()) {
                    val value = values.optString(j)
                    if (value in setOf("http", "tls", "quic", "dns", "bittorrent")) supported.put(value)
                    else skipped += "routing.protocol:$value"
                }
                if (supported.length() > 0) rule.put("protocol", supported)
            }
            // Preserve explicit match semantics. Never omit an invalid matcher and
            // accidentally turn a restricted direct/reject rule into a catch-all.
            if (source.has("network")) rule.put("network", source.opt("network"))
            if (source.has("port")) rule.put("port", source.opt("port"))
            if (source.has("sourcePort")) rule.put("source_port", source.opt("sourcePort"))
            try {
                normalizePortFields(rule, "port", "port_range")
                normalizePortFields(rule, "source_port", "source_port_range")
                normalizeNetwork(rule)
            } catch (_: IllegalArgumentException) {
                skipped += "routing.invalid-port-or-network"
                continue
            }
            if (rule.length() == 0) {
                skipped += "routing.empty-rule"
                continue
            }

            val outbound = source.optString("outboundTag")
            val balancer = source.optString("balancerTag")
            when {
                outbound in setOf("direct", "freedom") -> rule.put("action", "route").put("outbound", "direct")
                outbound in setOf("block", "blackhole") -> rule.put("action", "reject")
                outbound == "proxy" || outbound.startsWith("proxy-") -> rule.put("action", "route").put("outbound", "proxy")
                outbound.isNotBlank() -> {
                    skipped += "routing.outbound:$outbound"
                    continue
                }
                balancer.isNotBlank() -> rule.put("action", "route").put("outbound", "proxy")
                else -> {
                    skipped += "routing.rule-without-target"
                    continue
                }
            }
            if (rule.length() >= 2) routeRules.put(rule) else skipped += "routing.empty-rule"
        }
        return Converted(dnsOut, routeRules, skipped.toList(), ruleSets)
    }

    fun apply(configText: String, policyText: String?): String {
        if (policyText.isNullOrBlank()) return configText
        val policy = JSONObject(policyText)
        val config = JSONObject(configText)
        val dnsPolicy = policy.optJSONObject("dns") ?: JSONObject()
        if (dnsPolicy.length() > 0) {
            val dns = config.optJSONObject("dns") ?: JSONObject()
            val existingServers = dns.optJSONArray("servers") ?: JSONArray()
            val importedServers = dnsPolicy.optJSONArray("servers") ?: JSONArray()
            for (i in 0 until importedServers.length()) existingServers.put(importedServers.get(i))
            dns.put("servers", existingServers)
            val existingRules = dns.optJSONArray("rules") ?: JSONArray()
            val importedRules = dnsPolicy.optJSONArray("rules") ?: JSONArray()
            for (i in 0 until importedRules.length()) existingRules.put(importedRules.get(i))
            if (existingRules.length() > 0) dns.put("rules", existingRules)
            dns.put("reverse_mapping", true)
            dnsPolicy.optString("final").takeIf(String::isNotBlank)?.let { dns.put("final", it) }
            dnsPolicy.optString("strategy").takeIf(String::isNotBlank)?.let { dns.put("strategy", it) }
            config.put("dns", dns)
        }
        val route = config.optJSONObject("route") ?: JSONObject()
        val currentRules = route.optJSONArray("rules") ?: JSONArray()
        val importedRules = policy.optJSONArray("route_rules") ?: JSONArray()
        // Provider rules are ordered and must run before Vento's generic final route.
        val merged = JSONArray()
        merged.put(JSONObject().put("action", "sniff"))
        for (i in 0 until importedRules.length()) {
            val source = importedRules.getJSONObject(i)
            val converted = try {
                normalizeStoredRule(source)
            } catch (_: IllegalArgumentException) {
                throw IllegalArgumentException("Некорректные порты или сеть в сохранённом правиле маршрута #${i + 1}")
            }
            merged.put(converted)
        }
        for (i in 0 until currentRules.length()) merged.put(currentRules.get(i))
        if (merged.length() > 0) route.put("rules", merged)
        val currentRuleSets = route.optJSONArray("rule_set") ?: JSONArray()
        val importedRuleSets = policy.optJSONArray("route_rule_sets") ?: JSONArray()
        for (i in 0 until importedRuleSets.length()) {
            val item = importedRuleSets.optJSONObject(i) ?: continue
            if ((0 until currentRuleSets.length()).none { currentRuleSets.optJSONObject(it)?.optString("tag") == item.optString("tag") }) {
                currentRuleSets.put(item)
            }
        }
        if (currentRuleSets.length() > 0) {
            route.put("rule_set", currentRuleSets)
            val experimental = config.optJSONObject("experimental") ?: JSONObject()
            val cacheFile = experimental.optJSONObject("cache_file") ?: JSONObject()
            cacheFile.put("enabled", true)
            experimental.put("cache_file", cacheFile)
            config.put("experimental", experimental)
        }
        route.put("final", "proxy")
        config.put("route", route)
        return config.toString()
    }
}
