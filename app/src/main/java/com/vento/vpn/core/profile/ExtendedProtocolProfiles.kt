package com.vento.vpn.core.profile

import java.security.MessageDigest

private fun secretDigest(value: String): String =
    MessageDigest.getInstance("SHA-256").digest(value.toByteArray()).joinToString("") { "%02x".format(it) }

/** Hash unambiguously framed fields; delimiter characters inside credentials/options are data. */
private fun encodeIdentityParts(values: List<String>): String =
    buildString { values.forEach { append(it.length).append(':').append(it) } }

private fun identityDigest(parts: List<String>): String {
    val canonical = buildString { parts.forEach { append(it.length).append(':').append(it) } }
    return secretDigest(canonical)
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
    val amneziaOptions: Map<String, String> = emptyMap()
) : VpnProfile {
    override val identity get() = "wireguard:$server:$port:" + identityDigest(listOf(privateKey, peerPublicKey, presharedKey.orEmpty(),
            encodeIdentityParts(addresses), encodeIdentityParts(allowedIps),
            encodeIdentityParts(dns), mtu?.toString().orEmpty(),
            persistentKeepalive.orEmpty(), encodeIdentityParts(amneziaOptions.toSortedMap().flatMap { listOf(it.key, it.value) })))
    override val legacyIdentity get() = "wireguard:$server:$port:" + secretDigest(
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
    val pluginOptions: String? = null,
    override val description: String? = null
) : VpnProfile {
    override val identity get() = "ss:$server:$port:$method:" +
        identityDigest(listOf(password, plugin.orEmpty(), pluginOptions.orEmpty()))
    override val legacyIdentity get() = "ss:$server:$port:$method:" +
        secretDigest(listOf(password, plugin.orEmpty(), pluginOptions.orEmpty()).joinToString("|"))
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
    val alpn: List<String>,
    override val description: String? = null
) : VpnProfile {
    override val identity get() = "hysteria:$server:$port:" + identityDigest(listOf(auth, obfs.orEmpty(), obfsPassword.orEmpty(), upMbps?.toString().orEmpty(),
            downMbps?.toString().orEmpty(), serverName.orEmpty(), fingerprint.orEmpty(),
            insecure.toString(), encodeIdentityParts(alpn)))
    override val legacyIdentity get() = "hysteria:$server:$port:" + secretDigest(
        listOf(auth, obfs.orEmpty(), obfsPassword.orEmpty(), upMbps?.toString().orEmpty(),
            downMbps?.toString().orEmpty(), serverName.orEmpty(), fingerprint.orEmpty(),
            insecure.toString(), alpn.joinToString(",")).joinToString("|")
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
    val serverPorts: List<String> = emptyList(),
    val hopInterval: String? = null,
    override val description: String? = null
) : VpnProfile {
    override val identity get() = "hysteria2:$server:$port:" + identityDigest(listOf(password, obfs.orEmpty(), obfsPassword.orEmpty(), serverName.orEmpty(),
            fingerprint.orEmpty(), insecure.toString(), encodeIdentityParts(alpn),
            encodeIdentityParts(serverPorts), hopInterval.orEmpty()))
    override val legacyIdentity get() = "hysteria2:$server:$port:" + secretDigest(
        listOf(password, obfs.orEmpty(), obfsPassword.orEmpty(), serverName.orEmpty(),
            fingerprint.orEmpty(), insecure.toString(), alpn.joinToString(","),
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
    val alpn: List<String>,
    override val description: String? = null
) : VpnProfile {
    override val identity get() = "tuic:$server:$port:" + identityDigest(listOf(uuid, password, congestionControl, udpRelayMode, serverName.orEmpty(),
            fingerprint.orEmpty(), insecure.toString(), encodeIdentityParts(alpn)))
    override val legacyIdentity get() = "tuic:$server:$port:" + secretDigest(
        listOf(uuid, password, congestionControl, udpRelayMode, serverName.orEmpty(),
            fingerprint.orEmpty(), insecure.toString(), alpn.joinToString(",")).joinToString("|")
    )
    override val protocol get() = "TUIC"
    override fun toString() = "TuicProfile(server=$server, port=$port)"
}
