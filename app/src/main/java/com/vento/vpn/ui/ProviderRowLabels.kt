package com.vento.vpn.ui

import com.vento.vpn.core.profile.*

internal data class ProviderTitleParts(val flag: String?, val title: String)

/** Only detach a flag that is literally present in the provider's label. */
internal fun providerTitleParts(raw: String): ProviderTitleParts {
    val title = raw.trim()
    if (title.codePointCount(0, title.length) < 3) return ProviderTitleParts(null, title)
    val first = title.codePointAt(0)
    val offset = Character.charCount(first)
    val second = title.codePointAt(offset)
    if (first !in 0x1F1E6..0x1F1FF || second !in 0x1F1E6..0x1F1FF) return ProviderTitleParts(null, title)
    val end = offset + Character.charCount(second)
    val rest = title.substring(end).trimStart()
    return if (rest.isBlank()) ProviderTitleParts(null, title) else ProviderTitleParts(title.substring(0, end), rest)
}

private fun providerJsonSource(group: SingBoxConfigImporter.Group?): Boolean =
    group?.sourceFormat == "JSON" || group?.type?.let { it.startsWith("xray-config:") || it.startsWith("xray-balancer:") } == true

internal fun providerProtocolLine(profile: VpnProfile, group: SingBoxConfigImporter.Group? = null): String {
    val transport = when (profile) {
        is HysteriaProfile, is Hysteria2Profile, is TuicProfile -> listOf("QUIC", "TLS")
        else -> profile.transportLabel().split(" · ")
    }
    val parts = (listOf(profile.protocolDisplayName()) + transport).map { it.trim().uppercase(java.util.Locale.ROOT) }
        .filter { it.isNotBlank() }.distinct()
    // JSON is a source-format label, not a transport protocol. Only apply when
    // the importer has actually preserved an Xray JSON document/balancer.
    val isJson = providerJsonSource(group)
    return (parts + if (isJson) listOf("JSON") else emptyList()).joinToString(" / ")
}

/** A provider's own caption is the visible second line for a logical entry.
 * Do not describe a mixed automatic group as the protocol of its arbitrary first candidate. */
internal fun providerRowSubtitle(profile: VpnProfile?, group: SingBoxConfigImporter.Group?, description: String?): String {
    val caption = description?.takeIf { it.isNotBlank() && it != group?.name }
        ?.lineSequence()?.firstOrNull { it.isNotBlank() }?.trim()
    if (group?.type == "fallback") return "Обновите подписку · порядок резервных серверов"
    if (group?.isOrderedFallback() == true) {
        return listOfNotNull(caption, "Резерв при подключении · по порядку",
            "JSON".takeIf { providerJsonSource(group) }).joinToString(" · ")
    }
    if (group != null && !caption.isNullOrBlank()) {
        return caption + if (providerJsonSource(group)) " · JSON" else ""
    }
    if (group?.isUnavailable() == true) {
        return listOfNotNull(group.protocolHint?.uppercase(java.util.Locale.ROOT), group.sourceFormat
            ?: "JSON".takeIf { providerJsonSource(group) }).joinToString(" / ")
    }
    if (group?.isAutomatic() == true && group.memberTags.size > 1) {
        return if (providerJsonSource(group)) "JSON" else ""
    }
    return profile?.let { providerProtocolLine(it, group) }.orEmpty()
}


internal fun VpnProfile.protocolDisplayName(): String = when (this) {
    is VlessVpnProfile -> "VLESS"
    is VmessProfile -> "VMess"
    is TrojanProfile -> "Trojan"
    is ShadowsocksProfile -> "Shadowsocks"
    is HysteriaProfile -> "Hysteria"
    is Hysteria2Profile -> "Hysteria2"
    is TuicProfile -> "TUIC"
    is WireGuardProfile -> if (amneziaOptions.isEmpty()) "WireGuard" else "AmneziaWG"
    is SimpleProxyProfile -> if (proxyType == "socks") "SOCKS5" else "HTTP"
}

internal fun VpnProfile.transportLabel(): String = when (this) {
    is VlessVpnProfile -> "${value.network.uppercase()} · ${value.security.uppercase()}"
    is VmessProfile -> "${network.uppercase()} · ${if (tls) "TLS" else "без TLS"}"
    is TrojanProfile -> "${network.uppercase()} · ${if (tlsEnabled) "TLS" else "без TLS"}"
    is ShadowsocksProfile -> method.uppercase()
    is HysteriaProfile -> "UDP · QUIC"
    is Hysteria2Profile -> "UDP · QUIC"
    is TuicProfile -> "UDP · QUIC"
    is WireGuardProfile -> if (amneziaOptions.isEmpty()) "WireGuard · UDP" else "AmneziaWG · UDP"
    is SimpleProxyProfile -> "TCP"
}

