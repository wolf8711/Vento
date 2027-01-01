package com.vento.vpn.core.profile

/** A nested Mihomo URI is a publication, not a second subscription URL.
 * Keep the validated share link itself so no transport settings disappear
 * in a URI -> YAML -> JSON -> URI conversion. Invalid rows are metadata only. */
internal data class ClashProviderUriNode(
    val name: String,
    val type: String,
    val description: String?,
    val entry: Pair<String, VpnProfile>?
)

private val providerUriStart = Regex("(?i)^[a-z][a-z0-9+.-]*://")
private val additionalProviderUri = Regex("(?i)\\s+[a-z][a-z0-9+.-]*://")
private val providerUriSafeType = Regex("[a-z0-9+_-]{1,32}")

internal fun parseClashProviderUriNodes(payload: String): List<ClashProviderUriNode>? {
    // Official formats are mutually exclusive. Accept whole plain/Base64
    // URI lists only: never extract a subset of URI-looking lines from YAML,
    // a JSON document or an error page returned by the provider.
    val lines = VpnSubscriptionParser.structuredImportCandidates(payload)
        .firstNotNullOfOrNull { candidate ->
            candidate.lineSequence().map(String::trim).filter(String::isNotBlank).toList()
                .takeIf { it.isNotEmpty() && it.all { line -> providerUriStart.containsMatchIn(line) && !additionalProviderUri.containsMatchIn(line) } }
        } ?: return null
    return lines.map { raw ->
        val normalized = VpnSubscriptionParser.normalizeExplicitHttpsProxyLink(raw)
        val scheme = normalized.substringBefore("://").lowercase()
        val type = when (scheme) {
            "ss" -> "shadowsocks"
            "socks" -> "socks5"
            "hy2" -> "hysteria2"
            "wg", "awg", "amneziawg" -> "wireguard"
            "https-proxy" -> "http"
            else -> scheme.takeIf(providerUriSafeType::matches) ?: "uri"
        }
        // An ordinary HTTP(S) subscription address is not a proxy endpoint.
        // URI bodies cannot fetch any nested URLs or execute import directives.
        val isOrdinaryHttp = scheme == "http" && runCatching {
            java.net.URI(normalized.substringBefore('#')).rawUserInfo.isNullOrBlank()
        }.getOrDefault(true)
        val profile = if (isOrdinaryHttp) null
        else runCatching { VpnShareLinkParser.parse(normalized) }.getOrNull()
        if (profile != null) ClashProviderUriNode(profile.name, type, profile.description, normalized to profile)
        else {
            val row = unavailableUriPublication("unused", raw)
            ClashProviderUriNode(row.name, type, row.description, null)
        }
    }
}
