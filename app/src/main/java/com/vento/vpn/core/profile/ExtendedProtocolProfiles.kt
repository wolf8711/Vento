package com.vento.vpn.core.profile

import java.security.MessageDigest

private fun secretDigest(value: String): String =
    MessageDigest.getInstance("SHA-256").digest(value.toByteArray()).joinToString("") { "%02x".format(it) }

private fun appendIdentityPart(target: StringBuilder, key: String, value: String?) {
    value?.trim()?.takeIf(String::isNotEmpty)?.let { target.append('|').append(key).append('=').append(it) }
}

data class WireGuardProfile(
    val privateKey: String,
    val addresses: List<String>,
    val dns: List<String>,
    val mtu: Int?,
    val peerPublicKey: String,
    val presharedKey: String?,
    override val server: String,
    override val port: Int,
    override val name: String,
    val allowedIps: List<String>,
    val persistentKeepalive: String?,
    /** AmneziaWG parameters promoted onto the sing-box WireGuard endpoint. */
    val amneziaOptions: Map<String, String> = emptyMap()
) : VpnProfile {
    override val identity get() = "wireguard:$server:$port:" + secretDigest(
        listOf(privateKey, peerPublicKey, presharedKey.orEmpty(),
            addresses.joinToString(","), allowedIps.joinToString(","),
            dns.joinToString(","), mtu?.toString().orEmpty(),
            persistentKeepalive.orEmpty(), amneziaOptions.toSortedMap().toString()).joinToString("|")
    )
    override val protocol get() = "WireGuard"
    override fun toString() = "WireGuardProfile(server=$server, port=$port, name=$name)"
}

data class ShadowsocksProfile(
    val method: String,
    val password: String,
    override val server: String,
    override val port: Int,
    override val name: String,
    val plugin: String? = null,
    val pluginOptions: String? = null
) : VpnProfile {
    override val identity get() = "ss:$server:$port:$method:" +
        secretDigest(if (plugin.isNullOrBlank() && pluginOptions.isNullOrBlank()) password
            else listOf(password, plugin.orEmpty(), pluginOptions.orEmpty()).joinToString("|"))
    override val protocol get() = "Shadowsocks"
    override fun toString() = "ShadowsocksProfile(server=$server, port=$port, method=$method, plugin=$plugin)"
}

data class HysteriaProfile(
    val auth: String,
    override val server: String,
    override val port: Int,
    override val name: String,
    val obfs: String?,
    val obfsPassword: String?,
    val upMbps: Int?,
    val downMbps: Int?,
    val serverName: String?,
    val fingerprint: String?,
    val insecure: Boolean,
    val alpn: List<String>
) : VpnProfile {
    override val identity get() = buildString {
        append("hysteria:$server:$port:").append(secretDigest(listOf(auth, obfs.orEmpty(), obfsPassword.orEmpty()).joinToString("|")))
        appendIdentityPart(this, "sni", serverName)
        appendIdentityPart(this, "fp", fingerprint)
        append("|insecure=").append(insecure)
        append("|up=").append(upMbps).append("|down=").append(downMbps)
        if (alpn.isNotEmpty()) append("|alpn=").append(alpn.joinToString(","))
    }

    // Frozen identity from the previous release, used only to migrate persisted references.
    override val legacyIdentity get() = "hysteria:$server:$port:" + secretDigest(
        if (obfs.isNullOrBlank() && obfsPassword.isNullOrBlank()) auth
        else listOf(auth, obfs.orEmpty(), obfsPassword.orEmpty()).joinToString("|")
    )
    override val protocol get() = if (obfs.equals("xplus", ignoreCase = true)) "Hysteria+" else "Hysteria"
    override fun toString() = "HysteriaProfile(server=$server, port=$port)"
}

data class Hysteria2Profile(
    val password: String,
    override val server: String,
    override val port: Int,
    override val name: String,
    val obfs: String?,
    val obfsPassword: String?,
    val serverName: String?,
    val fingerprint: String?,
    val insecure: Boolean,
    val alpn: List<String>,
    /** Normalized sing-box port ranges, e.g. ["443:443", "8443:8445"]. */
    val serverPorts: List<String> = emptyList(),
    /** Port hopping interval in sing-box duration syntax, e.g. "10s". */
    val hopInterval: String? = null
) : VpnProfile {
    override val identity get() = buildString {
        append("hysteria2:$server:$port:").append(secretDigest(listOf(password, obfs.orEmpty(), obfsPassword.orEmpty(), serverPorts.joinToString(","), hopInterval.orEmpty()).joinToString("|")))
        appendIdentityPart(this, "sni", serverName)
        appendIdentityPart(this, "fp", fingerprint)
        append("|insecure=").append(insecure)
        if (alpn.isNotEmpty()) append("|alpn=").append(alpn.joinToString(","))
    }

    // Frozen identity from the previous release, used only to migrate persisted references.
    override val legacyIdentity get() = "hysteria2:$server:$port:" + secretDigest(
        if (serverPorts.isEmpty() && hopInterval.isNullOrBlank()) {
            if (obfs.isNullOrBlank() && obfsPassword.isNullOrBlank()) password
            else listOf(password, obfs.orEmpty(), obfsPassword.orEmpty()).joinToString("|")
        } else listOf(password, obfs.orEmpty(), obfsPassword.orEmpty(),
            serverPorts.joinToString(","), hopInterval.orEmpty()).joinToString("|")
    )
    override val protocol get() = "Hysteria2"
    override fun toString() = "Hysteria2Profile(server=$server, port=$port)"
}

data class TuicProfile(
    val uuid: String,
    val password: String,
    override val server: String,
    override val port: Int,
    override val name: String,
    val congestionControl: String,
    val udpRelayMode: String,
    val serverName: String?,
    val fingerprint: String?,
    val insecure: Boolean,
    val alpn: List<String>
) : VpnProfile {
    override val identity get() = buildString {
        append("tuic:$server:$port:$uuid:").append(secretDigest(password))
        appendIdentityPart(this, "cc", congestionControl)
        appendIdentityPart(this, "relay", udpRelayMode)
        appendIdentityPart(this, "sni", serverName)
        appendIdentityPart(this, "fp", fingerprint)
        append("|insecure=").append(insecure)
        if (alpn.isNotEmpty()) append("|alpn=").append(alpn.joinToString(","))
    }

    // Frozen identity from the previous release, used only to migrate persisted references.
    override val legacyIdentity get() = "tuic:$server:$port:$uuid:" + secretDigest(password)
    override val protocol get() = "TUIC"
    override fun toString() = "TuicProfile(server=$server, port=$port)"
}
