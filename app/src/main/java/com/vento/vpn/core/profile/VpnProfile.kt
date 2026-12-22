package com.vento.vpn.core.profile

import java.security.MessageDigest

/**
 * Protocol-neutral representation used by import and profile management.
 * Protocol-specific fields stay in their own models; secrets are never exposed
 * by toString() implementations.
 *
 * Identity includes every connection-affecting field, but excludes display name.
 */
sealed interface VpnProfile {
    val server: String
    val port: Int
    val name: String
    /** Optional provider-supplied server description (e.g. LTE/region labels). */
    val description: String? get() = null
    val identity: String
    /** Identity produced by the previous app version, used to migrate saved subscription membership. */
    val legacyIdentity: String? get() = null
    val previewIdentity: String? get() = null
    val protocol: String
}

/** Match a persisted membership ID from either the current or previous identity schema. */
fun VpnProfile.matchesStoredIdentity(
    storedIdentity: String?,
    currentIdentities: Set<String> = emptySet()
): Boolean = storedIdentity != null && (
    identity == storedIdentity ||
        (legacyIdentity == storedIdentity && storedIdentity !in currentIdentities)
)

/** Match source membership without confusing a current ID with another profile's legacy ID. */
fun VpnProfile.matchesAnyStoredIdentity(
    storedIdentities: Set<String>,
    currentIdentities: Set<String> = emptySet()
): Boolean = identity in storedIdentities ||
    (legacyIdentity?.let { it in storedIdentities && it !in currentIdentities } == true)

/**
 * Compute cleanup candidates after a source refresh. Keep a raw profile if another
 * source still references either its current ID or an unambiguous legacy alias.
 */
fun profilesToRemoveAfterSubscriptionRefresh(
    profiles: List<VpnProfile>,
    obsoleteIds: Set<String>,
    currentSubscriptionIds: Set<String>,
    otherSubscriptionIds: Set<String>
): List<VpnProfile> {
    if (obsoleteIds.isEmpty()) return emptyList()
    val currentIdentities = profiles.mapTo(mutableSetOf()) { it.identity }
    val candidates = profiles.filter { profile ->
        !profile.matchesAnyStoredIdentity(currentSubscriptionIds, currentIdentities) &&
            !profile.matchesAnyStoredIdentity(otherSubscriptionIds, currentIdentities) &&
            profile.matchesAnyStoredIdentity(obsoleteIds, currentIdentities)
    }
    // A legacy alias alone cannot establish ownership of multiple remaining nodes.
    val aliasCounts = candidates.distinctBy { it.identity }
        .mapNotNull { it.legacyIdentity }
        .groupingBy { it }.eachCount()
    return candidates.filter { profile ->
        profile.identity in obsoleteIds || profile.legacyIdentity?.let { aliasCounts[it] } == 1
    }
}

private fun appendPart(target: StringBuilder, key: String, value: String?) {
    val trimmed = value?.trim().orEmpty()
    if (trimmed.isNotEmpty()) target.append('|').append(key).append('=').append(trimmed)
}

/** Length-prefix arbitrary identity fields so embedded separators cannot collide. */
private fun appendIdentityPart(target: StringBuilder, key: String, value: String?) {
    val normalized = value?.trim().orEmpty()
    if (normalized.isNotEmpty()) {
        target.append('|').append(key).append('#').append(normalized.length).append(':').append(normalized)
    }
}

private fun encodeIdentityParts(values: List<String>): String =
    buildString { values.forEach { append(it.length).append(':').append(it) } }

/** Identical UTF-8 SHA-256 identity encoding without allocating a Formatter per byte. */
internal fun sha256ProfileHex(value: String): String {
    val bytes = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
    val hex = "0123456789abcdef"
    return buildString(bytes.size * 2) {
        for (byte in bytes) {
            val n = byte.toInt() and 0xff
            append(hex[n ushr 4])
            append(hex[n and 0x0f])
        }
    }
}

private fun digest(value: String): String = sha256ProfileHex(value)

/**
 * Apply a source-local display label without changing connection identity.
 * The same endpoint may legitimately have different labels in separate subscriptions.
 */
fun VpnProfile.withDisplayName(displayName: String): VpnProfile {
    val label = displayName.trim().takeIf(String::isNotEmpty) ?: name
    return when (this) {
        is VlessVpnProfile -> copy(value = value.copy(name = label))
        is VmessProfile -> copy(name = label)
        is TrojanProfile -> copy(name = label)
        is WireGuardProfile -> copy(name = label)
        is ShadowsocksProfile -> copy(name = label)
        is HysteriaProfile -> copy(name = label)
        is Hysteria2Profile -> copy(name = label)
        is TuicProfile -> copy(name = label)
        is SimpleProxyProfile -> copy(name = label)
    }
}

data class VlessVpnProfile(val value: VlessProfile) : VpnProfile {
    override val server get() = value.server
    override val port get() = value.port
    override val name get() = value.name
    override val description get() = value.description
    override val identity = buildString {
        append("vless:").append(value.id).append('@').append(value.server).append(':').append(value.port)
        append('|').append(value.network).append('|').append(value.security)
        appendIdentityPart(this, "flow", value.flow)
        appendIdentityPart(this, "path", value.path)
        appendIdentityPart(this, "host", value.hostHeader)
        appendIdentityPart(this, "svc", value.serviceName)
        appendIdentityPart(this, "sni", value.serverName)
        appendIdentityPart(this, "fp", value.fingerprint)
        appendIdentityPart(this, "pbk", value.publicKey)
        appendIdentityPart(this, "sid", value.shortId)
        appendIdentityPart(this, "spx", value.spiderX)
        appendIdentityPart(this, "mode", value.transportMode)
        if (value.alpn.isNotEmpty()) appendIdentityPart(this, "alpn", encodeIdentityParts(value.alpn))
        if (value.allowInsecure) append("|insecure=true")
        if (!value.xhttpExtra.isNullOrBlank()) append("|xhttp=").append(digest(value.xhttpExtra!!))
    }

    // Identity written by the previous #21 test build (not used for new imports).
    override val previewIdentity get() = buildString {
        append("vless:").append(value.id)
        append('@').append(value.server).append(':').append(value.port)
        append('|').append(value.network)
        append('|').append(value.security)
        appendPart(this, "flow", value.flow)
        appendPart(this, "path", value.path)
        appendPart(this, "host", value.hostHeader)
        appendPart(this, "svc", value.serviceName)
        appendPart(this, "sni", value.serverName)
        appendPart(this, "fp", value.fingerprint)
        appendPart(this, "sid", value.shortId)
        appendPart(this, "mode", value.transportMode)
        appendPart(this, "pbk", value.publicKey)
        appendPart(this, "spx", value.spiderX)
        if (value.alpn.isNotEmpty()) append("|alpn=").append(value.alpn.joinToString(","))
        append("|insecure=").append(value.allowInsecure)
        if (!value.xhttpExtra.isNullOrBlank()) {
            append("|xhttp=").append(value.xhttpExtra)
        }
    }

    override val legacyIdentity get() = buildString {
        append("vless:").append(value.id).append('@').append(value.server).append(':').append(value.port)
        append('|').append(value.network).append('|').append(value.security)
        appendPart(this, "flow", value.flow)
        appendPart(this, "path", value.path)
        appendPart(this, "host", value.hostHeader)
        appendPart(this, "svc", value.serviceName)
        appendPart(this, "sni", value.serverName)
        appendPart(this, "fp", value.fingerprint)
        appendPart(this, "sid", value.shortId)
        appendPart(this, "mode", value.transportMode)
        if (!value.xhttpExtra.isNullOrBlank()) append("|xhttp=").append(value.xhttpExtra!!.length)
    }
    override val protocol get() = "VLESS"
}

data class VmessProfile(
    val uuid: String,
    override val server: String,
    override val port: Int,
    override val name: String,
    val alterId: Int,
    val cipher: String,
    val network: String,
    val tls: Boolean,
    val serverName: String?,
    val fingerprint: String?,
    val path: String?,
    val host: String?,
    val serviceName: String?,
    val alpn: List<String>,
    override val description: String? = null
) : VpnProfile {
    override val identity = buildString {
        append("vmess:").append(uuid).append('@').append(server).append(':').append(port)
        append('|').append(network).append('|').append(if (tls) "tls" else "none")
        append("|aid=").append(alterId).append("|cipher=").append(cipher)
        appendIdentityPart(this, "path", path)
        appendIdentityPart(this, "host", host)
        appendIdentityPart(this, "svc", serviceName)
        appendIdentityPart(this, "sni", serverName)
        appendIdentityPart(this, "fp", fingerprint)
        if (alpn.isNotEmpty()) appendIdentityPart(this, "alpn", encodeIdentityParts(alpn))
    }

    // Identity written by the previous #21 test build (not used for new imports).
    override val previewIdentity get() = buildString {
        append("vmess:").append(uuid).append('@').append(server).append(':').append(port)
        append('|').append(network)
        append('|').append(if (tls) "tls" else "none")
        append("|aid=").append(alterId)
        appendPart(this, "cipher", cipher)
        appendPart(this, "path", path)
        appendPart(this, "host", host)
        appendPart(this, "svc", serviceName)
        appendPart(this, "sni", serverName)
        appendPart(this, "fp", fingerprint)
        if (alpn.isNotEmpty()) append("|alpn=").append(alpn.joinToString(","))
    }

    override val legacyIdentity get() = buildString {
        append("vmess:").append(uuid).append('@').append(server).append(':').append(port)
        append('|').append(network).append('|').append(if (tls) "tls" else "none")
        appendPart(this, "path", path)
        appendPart(this, "host", host)
        appendPart(this, "svc", serviceName)
        appendPart(this, "sni", serverName)
        appendPart(this, "fp", fingerprint)
        if (alpn.isNotEmpty()) append("|alpn=").append(alpn.joinToString(","))
    }
    override val protocol get() = "VMess"
    override fun toString() = "VmessProfile(server=$server, port=$port, name=$name, network=$network, tls=$tls)"
}

data class TrojanProfile(
    val password: String,
    override val server: String,
    override val port: Int,
    override val name: String,
    val serverName: String?,
    val fingerprint: String?,
    val network: String,
    val path: String?,
    val host: String?,
    val serviceName: String?,
    val alpn: List<String>,
    val allowInsecure: Boolean,
    val tlsEnabled: Boolean = true,
    override val description: String? = null
) : VpnProfile {
    override val identity = buildString {
        append("trojan:").append(server).append(':').append(port).append(':').append(digest(password))
        append('|').append(network).append('|').append(if (tlsEnabled) "tls" else "none")
        appendIdentityPart(this, "path", path)
        appendIdentityPart(this, "host", host)
        appendIdentityPart(this, "svc", serviceName)
        appendIdentityPart(this, "sni", serverName)
        appendIdentityPart(this, "fp", fingerprint)
        if (allowInsecure) append("|insecure=true")
        if (alpn.isNotEmpty()) appendIdentityPart(this, "alpn", encodeIdentityParts(alpn))
    }

    // Identity written by the previous #21 test build (not used for new imports).
    override val previewIdentity get() = buildString {
        append("trojan:").append(server).append(':').append(port).append(':')
        append(digest(password))
        append('|').append(network)
        append('|').append(if (tlsEnabled) "tls" else "none")
        appendPart(this, "path", path)
        appendPart(this, "host", host)
        appendPart(this, "svc", serviceName)
        appendPart(this, "sni", serverName)
        appendPart(this, "fp", fingerprint)
        if (alpn.isNotEmpty()) append("|alpn=").append(alpn.joinToString(","))
        append("|insecure=").append(allowInsecure)
    }

    override val legacyIdentity get() = buildString {
        append("trojan:").append(server).append(':').append(port).append(':')
        append(digest(password))
        append('|').append(network).append('|').append(if (tlsEnabled) "tls" else "none")
        appendPart(this, "path", path)
        appendPart(this, "host", host)
        appendPart(this, "svc", serviceName)
        appendPart(this, "sni", serverName)
        appendPart(this, "fp", fingerprint)
    }
    override val protocol get() = "Trojan"
    override fun toString() = "TrojanProfile(server=$server, port=$port, name=$name, network=$network, tls=$tlsEnabled)"
}
