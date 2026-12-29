package com.vento.vpn.core.profile


private fun appendPreviewPart(target: StringBuilder, key: String, value: String?) {
    value?.trim()?.takeIf(String::isNotEmpty)?.let { target.append('|').append(key).append('=').append(it) }
}

private fun secretDigest(value: String): String = sha256ProfileHex(value)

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
    override val identity = "wireguard:$server:$port:" + identityDigest(listOf(privateKey, peerPublicKey, presharedKey.orEmpty(),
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
    override val identity = "ss:$server:$port:$method:" +
        identityDigest(listOf(password, plugin.orEmpty(), pluginOptions.orEmpty()))
    override val legacyIdentity get() = "ss:$server:$port:$method:" +
        secretDigest(
            if (plugin.isNullOrBlank() && pluginOptions.isNullOrBlank()) password
            else listOf(password, plugin.orEmpty(), pluginOptions.orEmpty()).joinToString("|")
        )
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
    override val identity = "hysteria:$server:$port:" + identityDigest(listOf(auth, obfs.orEmpty(), obfsPassword.orEmpty(), upMbps?.toString().orEmpty(),
            downMbps?.toString().orEmpty(), serverName.orEmpty(), fingerprint.orEmpty(),
            insecure.toString(), encodeIdentityParts(alpn)))

    // Identity written by the previous #21 test build (not used for new imports).
    override val previewIdentity get() = buildString {
        append("hysteria:$server:$port:").append(secretDigest(listOf(auth, obfs.orEmpty(), obfsPassword.orEmpty()).joinToString("|")))
        appendPreviewPart(this, "sni", serverName)
        appendPreviewPart(this, "fp", fingerprint)
        append("|insecure=").append(insecure)
        append("|up=").append(upMbps).append("|down=").append(downMbps)
        if (alpn.isNotEmpty()) append("|alpn=").append(alpn.joinToString(","))
    }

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
    val serverPorts: List<String> = emptyList(),
    val hopInterval: String? = null,
    override val description: String? = null
) : VpnProfile {
    override val identity = "hysteria2:$server:$port:" + identityDigest(listOf(password, obfs.orEmpty(), obfsPassword.orEmpty(), serverName.orEmpty(),
            fingerprint.orEmpty(), insecure.toString(), encodeIdentityParts(alpn),
            encodeIdentityParts(serverPorts), hopInterval.orEmpty()))

    // Identity written by the previous #21 test build (not used for new imports).
    override val previewIdentity get() = buildString {
        append("hysteria2:$server:$port:").append(secretDigest(listOf(password, obfs.orEmpty(), obfsPassword.orEmpty(), serverPorts.joinToString(","), hopInterval.orEmpty()).joinToString("|")))
        appendPreviewPart(this, "sni", serverName)
        appendPreviewPart(this, "fp", fingerprint)
        append("|insecure=").append(insecure)
        if (alpn.isNotEmpty()) append("|alpn=").append(alpn.joinToString(","))
    }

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
    val alpn: List<String>,
    override val description: String? = null
) : VpnProfile {
    override val identity = "tuic:$server:$port:" + identityDigest(listOf(uuid, password, congestionControl, udpRelayMode, serverName.orEmpty(),
            fingerprint.orEmpty(), insecure.toString(), encodeIdentityParts(alpn)))

    // Identity written by the previous #21 test build (not used for new imports).
    override val previewIdentity get() = buildString {
        append("tuic:$server:$port:$uuid:").append(secretDigest(password))
        appendPreviewPart(this, "cc", congestionControl)
        appendPreviewPart(this, "relay", udpRelayMode)
        appendPreviewPart(this, "sni", serverName)
        appendPreviewPart(this, "fp", fingerprint)
        append("|insecure=").append(insecure)
        if (alpn.isNotEmpty()) append("|alpn=").append(alpn.joinToString(","))
    }

    override val legacyIdentity get() = "tuic:$server:$port:$uuid:" + secretDigest(password)
    override val protocol get() = "TUIC"
    override fun toString() = "TuicProfile(server=$server, port=$port)"
}


/** Standard forward proxy. HTTPS CONNECT is distinct from cleartext HTTP and never bypasses certificate verification. */
data class SimpleProxyProfile(
    val proxyType: String,
    override val server: String,
    override val port: Int,
    override val name: String,
    val username: String? = null,
    val password: String? = null,
    override val description: String? = null,
    val tlsEnabled: Boolean = false,
    val tlsServerName: String? = null,
    val tlsAlpn: List<String> = emptyList()
) : VpnProfile {
    init {
        require(proxyType == "http" || proxyType == "socks") { "Unsupported simple proxy type" }
        require(port in 1..65535)
        require(!tlsEnabled || proxyType == "http") { "TLS only supported for HTTP CONNECT" }
        require(tlsEnabled || (tlsServerName == null && tlsAlpn.isEmpty())) { "TLS options require HTTPS CONNECT" }
        require(tlsServerName == null || (tlsServerName.length in 1..253 &&
            tlsServerName.none { it.isWhitespace() || it.isISOControl() || it in "/?#@[]" })) { "Invalid TLS server name" }
        require(tlsAlpn.isEmpty() || tlsAlpn == listOf("http/1.1")) { "Only HTTP/1.1 CONNECT supported" }
    }

    // Do not change any existing HTTP/SOCKS5 identity or claim a legacy alias for TLS.
    override val identity: String = if (tlsEnabled) "https-proxy:$server:$port:" +
        identityDigest(listOf(username.orEmpty(), password.orEmpty(), tlsServerName.orEmpty(), tlsAlpn.joinToString(",")))
    else "$proxyType:$server:$port:" + identityDigest(listOf(username.orEmpty(), password.orEmpty()))
    override val legacyIdentity: String?
        get() = if (tlsEnabled) null else "$proxyType:$server:$port:" + secretDigest(
            listOf(username.orEmpty(), password.orEmpty()).joinToString("|")
        )
    override val protocol: String get() = when {
        tlsEnabled -> "HTTPS"
        proxyType == "socks" -> "SOCKS5"
        else -> "HTTP"
    }
    override fun toString() = "SimpleProxyProfile(type=$protocol, server=$server, port=$port, name=$name)"
}
