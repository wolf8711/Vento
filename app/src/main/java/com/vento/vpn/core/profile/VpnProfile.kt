package com.vento.vpn.core.profile

import java.security.MessageDigest

/**
 * Protocol-neutral representation used by import and profile management.
 * Protocol-specific fields stay in their own models; secrets are never exposed
 * by toString() implementations.
 *
 * identity must distinguish nodes that share host:port:uuid but differ by
 * transport, path, security or Reality parameters — otherwise subscription
 * import collapses many servers into one list entry.
 */
sealed interface VpnProfile {
    val server: String
    val port: Int
    val name: String
    val identity: String
    val legacyIdentity: String get() = identity
    val protocol: String
}

private fun appendPart(target: StringBuilder, key: String, value: String?) {
    val trimmed = value?.trim().orEmpty()
    if (trimmed.isNotEmpty()) {
        target.append('|').append(key).append('=').append(trimmed)
    }
}

data class VlessVpnProfile(val value: VlessProfile) : VpnProfile {
    override val server get() = value.server
    override val port get() = value.port
    override val name get() = value.name
    override val identity get() = buildString {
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

    // Frozen identity from the previous release, used only to migrate persisted references.
    override val legacyIdentity get() = buildString {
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
        if (!value.xhttpExtra.isNullOrBlank()) {
            append("|xhttp=").append(value.xhttpExtra!!.length)
        }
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
    val alpn: List<String>
) : VpnProfile {
    override val identity get() = buildString {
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

    // Frozen identity from the previous release, used only to migrate persisted references.
    override val legacyIdentity get() = buildString {
        append("vmess:").append(uuid).append('@').append(server).append(':').append(port)
        append('|').append(network)
        append('|').append(if (tls) "tls" else "none")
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
    val tlsEnabled: Boolean = true
) : VpnProfile {
    override val identity get() = buildString {
        append("trojan:").append(server).append(':').append(port).append(':')
        append(
            MessageDigest.getInstance("SHA-256")
                .digest(password.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
        )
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

    // Frozen identity from the previous release, used only to migrate persisted references.
    override val legacyIdentity get() = buildString {
        append("trojan:").append(server).append(':').append(port).append(':')
        append(
            MessageDigest.getInstance("SHA-256")
                .digest(password.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
        )
        append('|').append(network)
        append('|').append(if (tlsEnabled) "tls" else "none")
        appendPart(this, "path", path)
        appendPart(this, "host", host)
        appendPart(this, "svc", serviceName)
        appendPart(this, "sni", serverName)
        appendPart(this, "fp", fingerprint)
    }
    override val protocol get() = "Trojan"
    override fun toString() = "TrojanProfile(server=$server, port=$port, name=$name, network=$network, tls=true)"
}
