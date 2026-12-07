package com.vento.vpn.core.profile

import java.security.MessageDigest

/**
 * Protocol-neutral representation used by import and profile management.
 * Protocol-specific fields stay in their own models; secrets are never exposed
 * by toString() implementations.
 */
sealed interface VpnProfile {
    val server: String
    val port: Int
    val name: String
    val identity: String
    val protocol: String
}

data class VlessVpnProfile(val value: VlessProfile) : VpnProfile {
    override val server get() = value.server
    override val port get() = value.port
    override val name get() = value.name
    override val identity get() = "vless:${value.id}@${value.server}:${value.port}"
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
    override val identity get() = "vmess:$uuid@$server:$port"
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
    // Password is part of the endpoint identity; store only its digest, never the secret itself.
    override val identity get() = "trojan:$server:$port:" + MessageDigest.getInstance("SHA-256")
        .digest(password.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
    override val protocol get() = "Trojan"
    override fun toString() = "TrojanProfile(server=$server, port=$port, name=$name, network=$network, tls=true)"
}
