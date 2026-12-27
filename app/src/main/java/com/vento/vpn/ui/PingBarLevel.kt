package com.vento.vpn.ui

import android.content.SharedPreferences
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.platform.isUdpAutoProtocol

/** Keep signal tiers independent of Compose layout and drawing. */
internal fun pingBarLevel(value: String?): Int {
    val latency = value?.substringBefore(" ")?.toLongOrNull()
    return when {
        value.isNullOrBlank() || value.startsWith("UDP", ignoreCase = true) -> 0
        latency == null -> 1
        latency <= 80L -> 4
        latency <= 150L -> 3
        latency <= 250L -> 2
        else -> 1
    }
}

/** A port handshake, real proxy URLTest and unmeasured UDP are different states. */
internal fun pingDisplayLabel(value: String?): String {
    if (value.isNullOrBlank()) return "Не проверен"
    if (value.substringAfter(" · ") in setOf("GET","HEAD","ICMP")) return value
    if (value.startsWith("UDP", true)) return "UDP · нужен URLTest"
    val latency = value.substringBefore(" ").toLongOrNull()
    if (latency != null && latency > 0) return when {
        value.contains("URLTest", true) -> "$latency мс · URLTest"
        value.contains("TCP", true) -> "$latency мс · TCP"
        else -> "$latency мс"
    }
    return when {
        value.contains("URLTest", true) -> "Нет ответа · URLTest"
        value.contains("DNS", true) -> "Нет ответа · DNS"
        value.contains("TCP", true) -> "Нет ответа · TCP"
        else -> "Нет ответа"
    }
}

internal fun listPingMeasurement(direct: String?, outbound: String?, udp: Boolean): String? =
    if (!udp) direct else when {
        outbound.isNullOrBlank() -> "UDP · TCP не применяется"
        outbound.contains("URLTest OK") && outbound.substringBefore(" ").toLongOrNull()?.let { it > 0 } == true -> outbound
        else -> "Нет ответа · URLTest"
    }

/** Preserve separate preference keys; an HTTPS URLTest must never masquerade as TCP history. */
internal fun readListPing(prefs: SharedPreferences, profile: VpnProfile): Pair<String, Long>? {
    val id = profile.identity
    val method = prefs.getString("ping_method", "tcp") ?: "tcp"
    if (method in setOf("proxy_get","proxy_head","icmp")) {
        val key = "$id:list:$method"
        return prefs.getString(key, null)?.let { it to prefs.getLong("$key:at", 0L) }
    }
    val udp = isUdpAutoProtocol(profile.protocol)
    val direct = prefs.getString(id, null)
    val proxy = if (udp) prefs.getString("$id:outbound_probe_result", null) else null
    val label = listPingMeasurement(direct, proxy, udp) ?: return null
    val checked = if (udp) prefs.getLong("$id:outbound_probe_checked_at", 0L)
        else prefs.getLong("$id:checked_at", 0L)
    return label to checked
}

/** A provider AUTO row may publish the minimum measured member latency, but
 * never a made-up measurement for the logical group itself. Prefer comparable
 * measurement types; TCP and real proxy URLTest must not compete numerically. */
internal fun bestGroupMemberPing(values: List<String?>): String? {
    val measured = values.filterNotNull().filter { it.substringBefore(' ').toLongOrNull()?.let { ms -> ms > 0L } == true }
    if (measured.isEmpty()) return null
    val direct = measured.filter { it.endsWith(" · TCP") }
    val comparable = if (direct.isNotEmpty()) direct else {
        val method = measured.first().substringAfter(" · ", "")
        measured.filter { it.substringAfter(" · ", "") == method }
    }
    return comparable.minByOrNull { it.substringBefore(' ').toLong() }
}
