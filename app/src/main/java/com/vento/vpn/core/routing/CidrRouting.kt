package com.vento.vpn.core.routing

import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress

/**
 * Destination CIDR routing for sing-box. Direct rules are emitted first so
 * bypass rules win if a network is accidentally present in both lists.
 */
object CidrRouting {
    fun parseLines(raw: String): List<String> {
        val entries = raw.lineSequence().map(String::trim).filter(String::isNotEmpty).toList()
        require(entries.size <= 256) { "Можно добавить не более 256 CIDR-правил в один список." }
        entries.forEach { cidr ->
            require(isValidCidr(cidr)) { "Некорректная подсеть: $cidr" }
        }
        require(entries.distinct().size == entries.size) { "В списке есть повторяющиеся CIDR." }
        return entries
    }

    fun parseStored(raw: String?): List<String> =
        runCatching { parseLines(raw.orEmpty()) }.getOrDefault(emptyList())

    fun isValidCidr(value: String): Boolean {
        val parts = value.split('/')
        if (parts.size !in 1..2) return false
        val address = parts[0]
        if (address.isBlank() || '%' in address) return false
        val isIpv6 = ':' in address
        val prefix = if (parts.size == 2) parts[1].toIntOrNull() ?: return false
            else if (isIpv6) 128 else 32
        return if (isIpv6) {
            if (!address.matches(Regex("[0-9a-fA-F:.]+")) || prefix !in 0..128) return false
            runCatching { InetAddress.getByName(address).address.size == 16 }.getOrDefault(false)
        } else {
            if (prefix !in 0..32) return false
            val octets = address.split('.')
            octets.size == 4 && octets.all { part ->
                part.isNotEmpty() && part.all(Char::isDigit) &&
                    (part.length == 1 || part[0] != '0') &&
                    (part.toIntOrNull()?.let { it in 0..255 } == true)
            }
        }
    }

    fun appendRules(route: JSONObject, settings: AppRoutingSettings) {
        settings.requireValid()
        val rules = JSONArray()
        if (settings.directCidrs.isNotEmpty()) {
            rules.put(JSONObject()
                .put("ip_cidr", JSONArray(settings.directCidrs))
                .put("action", "route")
                .put("outbound", "direct"))
        }
        if (settings.proxyCidrs.isNotEmpty()) {
            rules.put(JSONObject()
                .put("ip_cidr", JSONArray(settings.proxyCidrs))
                .put("action", "route")
                .put("outbound", "proxy"))
        }
        if (rules.length() > 0) route.put("rules", rules)
    }
}
