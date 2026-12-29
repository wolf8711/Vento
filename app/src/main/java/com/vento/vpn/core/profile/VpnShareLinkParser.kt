package com.vento.vpn.core.profile

import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.UUID

class VpnShareLinkParseException(message: String) : IllegalArgumentException(message)

internal fun isWireGuardConfigStart(line: String?): Boolean =
    line.equals("[Interface]", ignoreCase = true) || line.equals("[Device]", ignoreCase = true)

/** Dispatches share links without changing the existing VLESS parser. */
object VpnShareLinkParser {
    fun parse(link: String): VpnProfile {
        val raw = VpnSubscriptionParser.normalizeExplicitHttpsProxyLink(link.trim().removePrefix("\uFEFF").trimStart())
        require(raw.isNotEmpty()) { "Пустая ссылка профиля" }
        val firstConfigLine = raw.lineSequence().map(String::trim)
            .firstOrNull { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith(";") }
        if (isWireGuardConfigStart(firstConfigLine)) return parseWireGuardConfig(raw)
        val scheme = raw.substringBefore("://", "").lowercase()
        val value = if (scheme == "vless") raw else escapeShareLabel(raw)
        val profile = when (scheme) {
            "vless" -> VlessVpnProfile(VlessUriParser.parse(value))
            "vmess" -> parseVmess(value)
            "trojan" -> parseTrojan(value)
            "ss", "shadowsocks" -> parseShadowsocks(value)
            "hysteria" -> parseHysteria(value)
            "hysteria2", "hy2" -> parseHysteria2(value)
            "tuic" -> parseTuic(value)
            "socks", "socks5", "http", "https-proxy" -> parseSimpleProxy(value, scheme)
            "wireguard", "wg", "awg", "amneziawg" -> parseWireGuardUri(value)
            else -> throw VpnShareLinkParseException("Поддерживаются VLESS, VMess, Trojan, Shadowsocks, Hysteria, Hysteria2, TUIC, SOCKS5, HTTP, HTTPS-прокси и WireGuard/AmneziaWG")
        }
        // Some providers place the label in the query while the fragment says NoName.
        val query = runCatching { queryMap(value.substringBefore('#').substringAfter('?', "")) }.getOrDefault(emptyMap())
        val queryLabels = providerLabelFields.map { field -> query.entries.firstOrNull { it.key.equals(field, true) }?.value }
        val queryDescription = query.entries.firstOrNull { it.key.equals("serverDescription", true) }?.value?.let(::decodeProviderDescription)
        val label = bestProviderLabel(profile.server, profile.name, *queryLabels.toTypedArray(), providerNameHintFromDescription(profile.description), providerNameHintFromDescription(queryDescription))
        return if (label == profile.name) profile else profile.withDisplayName(label)
    }

    private fun parseWireGuardUri(value: String): WireGuardProfile {
        val scheme = value.substringBefore("://").lowercase()
        val payload = value.substringAfter("://")
        val fragment = fragmentDetails(payload.substringAfter('#', ""), "").name
        val authorityCandidate = payload.substringBefore('#').substringBefore('?')
        // Amnezia panels may wrap a complete wg-quick file in base64 instead of a key@host URI.
        if (!authorityCandidate.contains('@') && !authorityCandidate.contains(':') &&
            !payload.substringBefore('#').contains('?') &&
            authorityCandidate.matches(Regex("[A-Za-z0-9_+/=-]+"))) {
            val normalized = authorityCandidate.replace('-', '+').replace('_', '/')
            val decoded = runCatching {
                val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
                String(java.util.Base64.getDecoder().decode(padded), StandardCharsets.UTF_8)
            }.getOrNull()
            if (decoded?.contains("[Interface]", ignoreCase = true) == true) {
                val labeled = if (fragment.isBlank()) decoded else "# $fragment\n$decoded"
                return parseWireGuardConfig(labeled)
            }
        }

        // A raw slash is legal inside a base64 private key but terminates URI user-info.
        val schemeEnd = value.indexOf("://") + 3
        val authorityEnd = value.indexOfAny(charArrayOf('?', '#'), schemeEnd).let { if (it < 0) value.length else it }
        val authority = value.substring(schemeEnd, authorityEnd)
        val userInfoEnd = authority.lastIndexOf('@')
        val safeValue = if (userInfoEnd >= 0) {
            val userInfo = authority.substring(0, userInfoEnd).replace("/", "%2F")
            value.substring(0, schemeEnd) + userInfo + authority.substring(userInfoEnd) + value.substring(authorityEnd)
        } else value
        val uri = runCatching { URI(safeValue) }.getOrElse {
            throw VpnShareLinkParseException("Некорректная WireGuard/AmneziaWG-ссылка")
        }
        val query = queryMap(uri.rawQuery).entries.associate { (key, v) ->
            key.lowercase().replace("_", "").replace("-", "") to v
        }
        fun q(vararg keys: String): String? = keys.firstNotNullOfOrNull { key ->
            query[key.lowercase().replace("_", "").replace("-", "")]?.takeIf(String::isNotBlank)
        }
        val privateKey = uri.rawUserInfo?.let(::decode)?.takeIf(String::isNotBlank)
            ?: q("privatekey", "private_key")
            ?: throw VpnShareLinkParseException("В WireGuard-ссылке отсутствует PrivateKey")
        val host = uri.host?.takeIf(String::isNotBlank)
            ?: throw VpnShareLinkParseException("В WireGuard-ссылке отсутствует сервер")
        val port = uri.port.takeIf { it in 1..65535 }
            ?: throw VpnShareLinkParseException("В WireGuard-ссылке отсутствует корректный порт")
        val publicKey = q("publickey", "public_key")
            ?: throw VpnShareLinkParseException("В WireGuard-ссылке отсутствует PublicKey")
        val addresses = q("address") ?: throw VpnShareLinkParseException("В WireGuard-ссылке отсутствует Address")
        val allowed = q("allowedips", "allowed_ips") ?: "0.0.0.0/0,::/0"
        val awgNames = setOf(
            "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
            "i1", "i2", "i3", "i4", "i5", "headerprotectionkey",
            "contentpaddingaddition", "rekeyaftertime", "rekeytimeout",
            "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts",
            "randomtrailers", "disablecookies", "id", "ip", "ib"
        )
        val interfaceLines = buildList {
            add("[Interface]")
            add("PrivateKey = $privateKey")
            add("Address = $addresses")
            q("dns")?.let { add("DNS = $it") }
            q("mtu")?.let { add("MTU = $it") }
            awgNames.forEach { key -> q(key)?.let { add("$key = $it") } }
            add("[Peer]")
            add("PublicKey = $publicKey")
            q("presharedkey", "preshared_key")?.let { add("PresharedKey = $it") }
            add("Endpoint = ${if (host.contains(':')) "[$host]" else host}:$port")
            add("AllowedIPs = $allowed")
            q("keepalive")?.let { add("PersistentKeepalive = $it") }
        }.joinToString("\n")
        val labeled = if (fragment.isBlank()) interfaceLines else "# $fragment\n$interfaceLines"
        return parseWireGuardConfig(labeled)
    }

    private fun parseWireGuardConfig(value: String): WireGuardProfile {
        val sections = linkedMapOf<String, MutableMap<String, String>>()
        var peerCount = 0
        var current = ""
        value.lineSequence().forEach { raw ->
            val line = raw.substringBefore('#').substringBefore(';').trim()
            if (line.isEmpty()) return@forEach
            if (line.startsWith("[") && line.endsWith("]")) {
                current = line.substring(1, line.length - 1).trim().lowercase()
                if (current == "peer") peerCount++
                sections.getOrPut(current) { linkedMapOf() }
            } else {
                val split = line.indexOf('=')
                if (split > 0 && current.isNotEmpty()) {
                    val rawKey = line.substring(0, split).trim().lowercase().replace("_", "").replace("-", "")
                    val key = when (rawKey) {
                        "headerprotectionkey" -> "header_protection_key"
                        "contentpaddingaddition" -> "content_padding_addition"
                        "rekeyaftertime" -> "rekey_after_time"
                        "rekeytimeout" -> "rekey_timeout"
                        "rejectaftertime" -> "reject_after_time"
                        "keepalivetimeout" -> "keepalive_timeout"
                        "maxhandshakeattempts" -> "max_handshake_attempts"
                        "randomtrailers" -> "random_trailers"
                        "disablecookies" -> "disable_cookies"
                        else -> rawKey
                    }
                    val values = sections.getOrPut(current) { linkedMapOf() }
                    val newValue = line.substring(split + 1).trim()
                    if (current == "device" && values.containsKey(key) && values[key] != newValue)
                        throw VpnShareLinkParseException("Конфликт параметров [Device]")
                    values[key] = newValue
                }
            }
        }
        val iface = sections["interface"] ?: throw VpnShareLinkParseException("В WireGuard конфигурации отсутствует [Interface]")
        if (peerCount != 1) throw VpnShareLinkParseException("Пока поддерживается один [Peer] в WireGuard конфигурации")
        val peer = sections["peer"] ?: throw VpnShareLinkParseException("В WireGuard конфигурации отсутствует [Peer]")
        fun required(map: Map<String, String>, key: String, label: String): String =
            map[key]?.takeIf(String::isNotBlank) ?: throw VpnShareLinkParseException("В WireGuard конфигурации отсутствует $label")
        fun list(map: Map<String, String>, key: String): List<String> =
            map[key].orEmpty().split(',').map(String::trim).filter(String::isNotBlank)
        fun validateKey(key: String, label: String) {
            val decoded = runCatching { java.util.Base64.getDecoder().decode(key) }.getOrNull()
            if (decoded?.size != 32) throw VpnShareLinkParseException("$label должен быть Base64-ключом WireGuard длиной 32 байта")
        }
        val privateKey = required(iface, "privatekey", "PrivateKey")
        val publicKey = required(peer, "publickey", "PublicKey")
        validateKey(privateKey, "PrivateKey")
        validateKey(publicKey, "PublicKey")
        peer["presharedkey"]?.takeIf(String::isNotBlank)?.let { validateKey(it, "PresharedKey") }
        val endpoint = required(peer, "endpoint", "Endpoint")
        val endpointHost: String
        val endpointPort: Int
        if (endpoint.startsWith("[")) {
            val end = endpoint.indexOf(']')
            if (end < 0 || endpoint.getOrNull(end + 1) != ':') throw VpnShareLinkParseException("Некорректный WireGuard Endpoint")
            endpointHost = endpoint.substring(1, end)
            endpointPort = endpoint.substring(end + 2).toIntOrNull() ?: 0
        } else {
            val colon = endpoint.lastIndexOf(':')
            if (colon <= 0) throw VpnShareLinkParseException("Некорректный WireGuard Endpoint")
            endpointHost = endpoint.substring(0, colon)
            endpointPort = endpoint.substring(colon + 1).toIntOrNull() ?: 0
        }
        if (endpointPort !in 1..65535) throw VpnShareLinkParseException("Некорректный порт WireGuard")
        val addresses = list(iface, "address").map { address ->
            if ('/' in address) address else if (':' in address) "$address/128" else "$address/32"
        }
        if (addresses.isEmpty()) throw VpnShareLinkParseException("В WireGuard конфигурации отсутствует Address")
        val allowed = list(peer, "allowedips").ifEmpty { listOf("0.0.0.0/0", "::/0") }
        if (allowed.isEmpty()) throw VpnShareLinkParseException("В WireGuard конфигурации отсутствует AllowedIPs")
        val rawMtu = iface["mtu"]?.toIntOrNull()?.takeIf { it in 576..9000 }
        val keepalive = peer["persistentkeepalive"]?.takeIf(String::isNotBlank)?.also {
            val parts = it.split('-', limit = 2)
            val valid = parts.size in 1..2 && parts.all { part -> part.toIntOrNull()?.let { n -> n in 0..65535 } == true } &&
                (parts.size == 1 || parts[0].toInt() <= parts[1].toInt())
            if (!valid) throw VpnShareLinkParseException("Некорректный PersistentKeepalive в WireGuard")
        }
        val awgKeys = setOf(
            "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
            "i1", "i2", "i3", "i4", "i5", "header_protection_key",
            "content_padding_addition", "rekey_after_time", "rekey_timeout",
            "reject_after_time", "keepalive_timeout", "max_handshake_attempts",
            "random_trailers", "disable_cookies", "id", "ip", "ib"
        )
        // AWG 3.x can separate obfuscation parameters into [Device]. Never
        // discard that section and accidentally generate ordinary WireGuard.
        val device = sections["device"].orEmpty()
        if (device.keys.any { it !in awgKeys })
            throw VpnShareLinkParseException("Неподдерживаемый параметр [Device]")
        val mergedAwg = iface.filterKeys { it in awgKeys }.toMutableMap()
        device.forEach { (key, value) ->
            if (mergedAwg.containsKey(key) && mergedAwg[key] != value)
                throw VpnShareLinkParseException("Конфликт параметров [Interface] и [Device]")
            mergedAwg[key] = value
        }
        // Normalize the documented alternate hex encoding to the exact same
        // 32-byte value and canonical identity as the equivalent Base64 key.
        mergedAwg["header_protection_key"]?.let { raw ->
            if (raw.matches(Regex("[0-9a-fA-F]{64}"))) {
                val bytes = ByteArray(32) { index -> raw.substring(index * 2, index * 2 + 2).toInt(16).toByte() }
                mergedAwg["header_protection_key"] = java.util.Base64.getEncoder().encodeToString(bytes)
            }
        }
        val hasExplicitI1 = !mergedAwg["i1"].isNullOrBlank()
        val awgOptions = mergedAwg.filterKeys { !(hasExplicitI1 && it in setOf("id", "ip", "ib")) }
        val mtu = if (awgOptions.isNotEmpty()) minOf(rawMtu ?: 1280, 1280) else rawMtu
        val numericAwg = setOf("jc", "jmin", "jmax", "s1", "s2", "s3", "s4")
        numericAwg.forEach { key ->
            if (key in awgOptions && awgOptions[key]?.toIntOrNull()?.let { it >= 0 } != true)
                throw VpnShareLinkParseException("Некорректный AmneziaWG параметр ${key.uppercase()}")
        }
        listOf("h1", "h2", "h3", "h4").forEach { key ->
            awgOptions[key]?.let { raw ->
                val parts = raw.split('-', limit = 2)
                val valid = parts.size in 1..2 && parts.all { it.toLongOrNull()?.let { n -> n in 0L..4294967295L } == true } &&
                    (parts.size == 1 || parts[0].toLong() <= parts[1].toLong())
                if (!valid) throw VpnShareLinkParseException("Некорректный AmneziaWG параметр ${key.uppercase()}")
            }
        }
        val headerRanges = listOf("h1", "h2", "h3", "h4").mapNotNull { key ->
            awgOptions[key]?.let { raw ->
                val parts = raw.split('-', limit = 2).map(String::toLong)
                key to (parts.first()..(parts.last()))
            }
        }
        for (i in headerRanges.indices) for (j in i + 1 until headerRanges.size) {
            val a = headerRanges[i].second
            val b = headerRanges[j].second
            if (a.first <= b.last && b.first <= a.last)
                throw VpnShareLinkParseException("Диапазоны AmneziaWG H-параметров пересекаются")
        }
        listOf("random_trailers", "disable_cookies").forEach { key ->
            awgOptions[key]?.let { if (!it.equals("true", true) && !it.equals("false", true) &&
                !it.equals("on", true) && !it.equals("off", true) && it !in setOf("0", "1"))
                throw VpnShareLinkParseException("Некорректный AmneziaWG параметр ${key.uppercase()}") }
        }
        awgOptions["header_protection_key"]?.let { encoded ->
            val decoded = runCatching { java.util.Base64.getDecoder().decode(encoded) }.getOrNull()
            if (decoded == null || decoded.size != 32 || decoded.all { it == 0.toByte() })
                throw VpnShareLinkParseException("HeaderProtectionKey должен быть ненулевым Base64-ключом длиной 32 байта")
            listOf("s1", "s2", "s3", "s4").forEach { key ->
                if (awgOptions[key]?.toIntOrNull()?.let { it >= 12 } != true)
                    throw VpnShareLinkParseException("Для HeaderProtectionKey параметр ${key.uppercase()} должен быть не меньше 12")
            }
        }
        awgOptions["ip"]?.let { if (it.lowercase() !in setOf("quic", "dns", "stun", "sip"))
            throw VpnShareLinkParseException("Некорректный AmneziaWG параметр IP") }
        awgOptions["ib"]?.let { browser ->
            if (browser.lowercase() !in setOf("chrome", "firefox", "curl") || !awgOptions["ip"].equals("quic", true))
                throw VpnShareLinkParseException("Параметр AmneziaWG IB поддерживается только с IP=quic")
        }
        awgOptions["id"]?.let { domain ->
            val valid = domain.length <= 253 && domain.split('.').all { label ->
                label.isNotEmpty() && label.length <= 63 && label.matches(Regex("[A-Za-z0-9_-]+")) &&
                    !label.startsWith('-') && !label.endsWith('-')
            }
            if (!valid) throw VpnShareLinkParseException("Некорректный домен AmneziaWG ID")
        }
        listOf("content_padding_addition", "rekey_after_time", "rekey_timeout",
            "reject_after_time", "keepalive_timeout", "max_handshake_attempts").forEach { key ->
            awgOptions[key]?.let { raw ->
                val parts = raw.split('-', limit = 2)
                val valid = parts.size in 1..2 && parts.all { it.toLongOrNull()?.let { n -> n >= 0 } == true } &&
                    (parts.size == 1 || parts[0].toLong() <= parts[1].toLong())
                if (!valid) throw VpnShareLinkParseException("Некорректный AmneziaWG параметр ${key.uppercase()}")
            }
        }
        val comment = value.lineSequence().firstOrNull { it.trim().startsWith("#") }
            ?.trim()?.removePrefix("#")?.trim()?.replaceFirst(Regex("(?i)^Name\\s*=\\s*"), "")
        val name = bestProviderLabel(endpointHost, comment)
        return WireGuardProfile(
            privateKey = privateKey, addresses = addresses, dns = list(iface, "dns"), mtu = mtu,
            peerPublicKey = publicKey, presharedKey = peer["presharedkey"]?.takeIf(String::isNotBlank),
            server = endpointHost, port = endpointPort, name = name,
            allowedIps = allowed, persistentKeepalive = keepalive, amneziaOptions = awgOptions
        )
    }

    private fun parseVmess(value: String): VmessProfile {
        val encoded = value.substringAfter("://", "").substringBefore('#').trim()
        if (encoded.isBlank()) throw VpnShareLinkParseException("В VMess-ссылке отсутствуют данные")
        val jsonText = try {
            val normalized = encoded.replace('-', '+').replace('_', '/')
            val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
            String(java.util.Base64.getDecoder().decode(padded), StandardCharsets.UTF_8)
        } catch (_: Exception) {
            throw VpnShareLinkParseException("Не удалось декодировать VMess Base64")
        }
        val json = try { JSONObject(jsonText) } catch (_: Exception) {
            throw VpnShareLinkParseException("Некорректный JSON в VMess-ссылке")
        }
        fun text(vararg keys: String): String? = keys.firstNotNullOfOrNull { key ->
            json.opt(key)?.takeUnless { it == JSONObject.NULL }?.toString()?.takeIf { it.isNotBlank() }
        }
        val server = text("add", "address", "server")
            ?: throw VpnShareLinkParseException("В VMess-ссылке не указан сервер")
        val port = text("port")?.toIntOrNull()
            ?.takeIf { it in 1..65535 }
            ?: throw VpnShareLinkParseException("Некорректный порт VMess")
        val uuid = text("id", "uuid")
            ?: throw VpnShareLinkParseException("В VMess-ссылке отсутствует UUID")
        try { UUID.fromString(uuid) } catch (_: Exception) {
            throw VpnShareLinkParseException("Некорректный UUID VMess")
        }
        val alterId = text("aid")?.toIntOrNull()?.takeIf { it >= 0 } ?: 0
        val network = (text("net", "type") ?: "tcp").lowercase()
        if (network !in setOf("tcp", "ws", "grpc", "httpupgrade", "http", "h2")) {
            throw VpnShareLinkParseException("Транспорт VMess $network пока не поддерживается")
        }
        val tlsMode = (text("tls") ?: "").lowercase()
        if (tlsMode !in setOf("", "none", "tls")) {
            throw VpnShareLinkParseException("Защита VMess $tlsMode пока не поддерживается")
        }
        val fragment = fragmentDetails(value.substringAfter('#', ""), server)
        val jsonLabels = (listOf("ps") + providerLabelFields.filterNot { it == "ps" }).map { json.opt(it) as? String }
        val description = fragment.description ?: providerConfigDescription(json)
        val portName = bestProviderLabel(server, *jsonLabels.toTypedArray(), fragment.name, providerNameHintFromDescription(description))
        val path = text("path")
        val host = text("host")
        val serviceName = text("serviceName", "service_name")
        return VmessProfile(
            uuid=uuid, server=server, port=port, name=portName, alterId=alterId,
            cipher=(text("scy", "security") ?: "auto").also { cipher ->
                if (cipher !in setOf("auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-ctr")) {
                    throw VpnShareLinkParseException("VMess encryption $cipher не поддерживается sing-box-lx")
                }
            }, network=network,
            tls=tlsMode == "tls" || network == "h2", serverName=text("sni", "serverName") ?: host,
            fingerprint=text("fp"), path=path, host=host, serviceName=serviceName,
            alpn=text("alpn")?.split(',')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty(),
            description=description
        )
    }

    private fun parseTrojan(value: String): TrojanProfile {
        val uri = try { URI(value) } catch (_: Exception) {
            throw VpnShareLinkParseException("Некорректный формат Trojan-ссылки")
        }
        val password = uri.rawUserInfo?.let(::decode)
            ?.takeIf { it.isNotBlank() }
            ?: throw VpnShareLinkParseException("В Trojan-ссылке отсутствует пароль")
        val server = uri.host?.takeIf { it.isNotBlank() }
            ?: throw VpnShareLinkParseException("В Trojan-ссылке не указан сервер")
        val port = uri.port.takeIf { it in 1..65535 }
            ?: throw VpnShareLinkParseException("Некорректный порт Trojan")
        val query = uri.rawQuery.orEmpty().split('&').filter(String::isNotBlank).associate { item ->
            val split = item.indexOf('=')
            decode(if (split < 0) item else item.substring(0, split)) to
                decode(if (split < 0) "" else item.substring(split + 1))
        }
        val network = (query["type"] ?: "tcp").lowercase()
        if (network !in setOf("tcp", "ws", "grpc", "httpupgrade", "http")) {
            throw VpnShareLinkParseException("Транспорт Trojan $network пока не поддерживается")
        }
        return TrojanProfile(
            password=password, server=server, port=port,
            name=fragmentDetails(uri.rawFragment, server).name,
            serverName=query["sni"] ?: query["peer"],
            fingerprint=query["fp"], network=network,
            path=query["path"], host=query["host"],
            serviceName=query["serviceName"] ?: query["service_name"],
            alpn=query["alpn"]?.split(',')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty(),
            allowInsecure=query["allowInsecure"] == "1" || query["allowInsecure"].equals("true", true),
            tlsEnabled=!query["security"].equals("none", true),
            description=fragmentDetails(uri.rawFragment, server).description
        )
    }


    private fun parseShadowsocks(value: String): ShadowsocksProfile {
        val body = value.substringAfter("://").substringBefore('#').substringBefore('?')
        val normalizedLink = if ('@' !in body) {
            // Legacy SS links encode method:password@host:port as a single Base64 block.
            val decoded = runCatching {
                val encoded = decode(body).replace('-', '+').replace('_', '/')
                String(java.util.Base64.getDecoder().decode(encoded), Charsets.UTF_8)
            }.getOrNull() ?: throw VpnShareLinkParseException("Некорректная Shadowsocks-ссылка")
            val credentials = decoded.substringBeforeLast('@', "")
            val endpoint = decoded.substringAfterLast('@', "")
            if (':' !in credentials || endpoint.isBlank() || endpoint.any { it in "/?#" }) {
                throw VpnShareLinkParseException("Некорректная Shadowsocks-ссылка")
            }
            val auth = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(credentials.toByteArray())
            "ss://$auth@$endpoint" + value.substringAfter("://").drop(body.length)
        } else value
        val uri = try { URI(normalizedLink) } catch (_: Exception) {
            throw VpnShareLinkParseException("Некорректная Shadowsocks-ссылка")
        }
        val rawFragment = uri.rawFragment
        val rawUserInfo = uri.rawUserInfo ?: value.substringAfter("://").substringBefore('@', "")
        val decodedUserInfo = runCatching { decode(rawUserInfo) }.getOrDefault(rawUserInfo)
        val credentials = if (decodedUserInfo.contains(':')) decodedUserInfo else {
            runCatching {
                val normalized = decodedUserInfo.replace('-', '+').replace('_', '/')
                String(java.util.Base64.getDecoder().decode(normalized + "=".repeat((4-normalized.length%4)%4)), Charsets.UTF_8)
            }.getOrDefault(decodedUserInfo)
        }
        val method = credentials.substringBefore(':').takeIf { it.isNotBlank() }
            ?: throw VpnShareLinkParseException("В Shadowsocks не указан метод шифрования")
        val password = credentials.substringAfter(':', "").takeIf { it.isNotBlank() }
            ?: throw VpnShareLinkParseException("В Shadowsocks не указан пароль")
        val host = uri.host?.removeSurrounding("[", "]") ?: throw VpnShareLinkParseException("В Shadowsocks не указан сервер")
        val port = uri.port.takeIf { it in 1..65535 } ?: throw VpnShareLinkParseException("Некорректный порт Shadowsocks")
        val query = queryMap(uri.rawQuery)
        val rawPlugin = query["plugin"].orEmpty()
        val pluginParts = rawPlugin.split(';', limit = 2)
        val plugin = pluginParts.firstOrNull()?.trim()?.takeIf(String::isNotBlank)
        val pluginOptions = query["plugin_opts"]?.takeIf(String::isNotBlank)
            ?: pluginParts.getOrNull(1)?.takeIf(String::isNotBlank)
        if (plugin != null && plugin !in setOf("obfs-local", "v2ray-plugin")) {
            throw VpnShareLinkParseException("Shadowsocks SIP003-плагин $plugin не поддерживается ядром")
        }
        if (plugin == null && !pluginOptions.isNullOrBlank()) {
            throw VpnShareLinkParseException("В Shadowsocks plugin_opts указан без plugin")
        }
        val fragment = fragmentDetails(rawFragment, host)
        return ShadowsocksProfile(method, password, host, port, fragment.name, plugin, pluginOptions, fragment.description)
    }

    private fun parseHysteria(value: String): HysteriaProfile {
        val uri = URI(value)
        val query = queryMap(uri.rawQuery)
        val host = uri.host ?: throw VpnShareLinkParseException("В Hysteria не указан сервер")
        val port = uri.port.takeIf { it in 1..65535 } ?: 443
        val auth = decode(uri.rawUserInfo.orEmpty()).ifBlank { query["auth"] ?: query["auth_str"].orEmpty() }
        if (auth.isBlank()) throw VpnShareLinkParseException("В Hysteria не указан auth")
        val fragment = fragmentDetails(uri.rawFragment, host)
        return HysteriaProfile(auth, host, port, fragment.name,
            query["obfs"], query["obfsParam"] ?: query["obfs-param"] ?: query["obfs-password"],
            query["upmbps"]?.toIntOrNull(), query["downmbps"]?.toIntOrNull(),
            query["sni"] ?: query["peer"], query["fp"], query["insecure"] == "1" || query["insecure"].equals("true", true),
            query["alpn"]?.split(',')?.filter(String::isNotBlank).orEmpty(), fragment.description)
    }

    private fun parseHysteria2(value: String): Hysteria2Profile {
        // Java URI rejects a comma-separated port list in the authority. Parse the
        // authority ourselves, then build a sanitized URI using its first port.
        val schemeEnd = value.indexOf("://").let { if (it < 0) -1 else it + 3 }
        if (schemeEnd < 3) throw VpnShareLinkParseException("Некорректная Hysteria2-ссылка")
        val authorityEnd = value.indexOfAny(charArrayOf('/', '?', '#'), schemeEnd)
            .let { if (it < 0) value.length else it }
        val authority = value.substring(schemeEnd, authorityEnd)
        val userInfoPrefix = authority.substringBeforeLast('@', "").let {
            if ('@' in authority) "$it@" else ""
        }
        val hostPort = authority.substringAfterLast('@')
        val host: String
        val authorityPorts: String?
        val hostAuthority: String
        if (hostPort.startsWith("[")) {
            val end = hostPort.indexOf(']')
            if (end < 0) throw VpnShareLinkParseException("Некорректный IPv6-сервер Hysteria2")
            host = hostPort.substring(1, end)
            val suffix = hostPort.substring(end + 1)
            authorityPorts = suffix.removePrefix(":").takeIf { suffix.startsWith(":") && it.isNotBlank() }
            hostAuthority = hostPort.substring(0, end + 1)
        } else {
            val colon = hostPort.lastIndexOf(':')
            if (colon > 0) {
                host = hostPort.substring(0, colon)
                authorityPorts = hostPort.substring(colon + 1).takeIf(String::isNotBlank)
                hostAuthority = host
            } else {
                host = hostPort
                authorityPorts = null
                hostAuthority = hostPort
            }
        }
        if (host.isBlank()) throw VpnShareLinkParseException("В Hysteria2 не указан сервер")
        val portSpec = authorityPorts
        val firstAuthorityPort = portSpec?.substringBefore(',')?.substringBefore('-')
        val sanitizedAuthority = userInfoPrefix + hostAuthority +
            firstAuthorityPort?.let { ":$it" }.orEmpty()
        val safeValue = value.substring(0, schemeEnd) + sanitizedAuthority + value.substring(authorityEnd)
        val uri = try { URI(safeValue) } catch (_: Exception) {
            throw VpnShareLinkParseException("Некорректная Hysteria2-ссылка")
        }
        val query = queryMap(uri.rawQuery)
        val linkPorts = query["mport"] ?: query["ports"] ?: authorityPorts
        val serverPorts = linkPorts?.split(',')?.map { raw ->
            val item = raw.trim()
            val parts = item.split('-', limit = 2)
            val first = parts[0].toIntOrNull()
            val last = if (parts.size == 2) parts[1].toIntOrNull() else first
            if (first == null || last == null || first !in 1..65535 || last !in 1..65535 || first > last) {
                throw VpnShareLinkParseException("Некорректный диапазон портов Hysteria2: $item")
            }
            "$first:$last"
        }.orEmpty()
        val port = serverPorts.firstOrNull()?.substringBefore(':')?.toIntOrNull()
            ?: 443
        val rawUserInfo = authority.substringBeforeLast('@', "").takeIf { '@' in authority }
        val password = decode(rawUserInfo.orEmpty()).ifBlank { query["password"].orEmpty() }
        if (password.isBlank()) throw VpnShareLinkParseException("В Hysteria2 не указан пароль")
        val hopSeconds = (query["mportHopInt"] ?: query["portHopInt"])?.toIntOrNull()
        val hopInterval = query["hop_interval"]?.takeIf(String::isNotBlank)
            ?: hopSeconds?.takeIf { it in 1..86400 }?.let { "${it}s" }
        if ((query["mportHopInt"] != null || query["portHopInt"] != null) && hopInterval == null) {
            throw VpnShareLinkParseException("Некорректный интервал переключения портов Hysteria2")
        }
        val fragment = fragmentDetails(uri.rawFragment, host)
        return Hysteria2Profile(password, host, port, fragment.name,
            query["obfs"]?.lowercase(), query["obfs-password"] ?: query["obfsPassword"],
            query["sni"], query["fp"], query["insecure"] == "1" || query["insecure"].equals("true", true),
            query["alpn"]?.split(',')?.map(String::trim)?.filter(String::isNotBlank).orEmpty(),
            serverPorts, hopInterval, fragment.description)
    }

    private fun parseSimpleProxy(value: String, scheme: String): SimpleProxyProfile {
        val uri = runCatching { URI(value) }.getOrElse {
            throw VpnShareLinkParseException("Некорректная ссылка HTTP/SOCKS5")
        }
        val host = uri.host?.removeSurrounding("[", "]")?.takeIf(String::isNotBlank)
            ?: throw VpnShareLinkParseException("В прокси не указан сервер")
        val port = uri.port.takeIf { it in 1..65535 }
            ?: throw VpnShareLinkParseException("В прокси не указан корректный порт")
        if (uri.rawPath.orEmpty().isNotBlank() && uri.rawPath != "/") {
            throw VpnShareLinkParseException("В ссылке прокси не поддерживается путь")
        }
        val parts = uri.rawUserInfo.orEmpty().split(':', limit = 2).map(::decode)
        val username = parts.firstOrNull().orEmpty().takeIf(String::isNotBlank)
        val password = parts.getOrNull(1)?.takeIf(String::isNotBlank)
        val fragment = fragmentDetails(uri.rawFragment, host)
        val tlsEnabled = scheme == "https-proxy"
        val query = queryMap(uri.rawQuery)
        if (tlsEnabled) {
            require(query.keys.all { it in setOf("sni", "alpn") } &&
                query.size == uri.rawQuery.orEmpty().split('&').count(String::isNotBlank) &&
                (!query.containsKey("sni") || !query["sni"].isNullOrBlank()) &&
                (!query.containsKey("alpn") || query["alpn"] == "http/1.1")) {
                "Неподдерживаемые параметры HTTPS-прокси"
            }
        } else {
            // Never silently downgrade a share link explicitly asking for TLS.
            require(query.keys.none { it.lowercase() in setOf("tls", "security", "sni", "alpn", "insecure", "allowinsecure", "skip-cert-verify") }) {
                "Для HTTPS-прокси используйте явный формат https-proxy"
            }
        }
        return SimpleProxyProfile(
            proxyType = if (scheme == "http" || tlsEnabled) "http" else "socks",
            server = host,
            port = port,
            name = fragment.name,
            username = username,
            password = password,
            description = fragment.description,
            tlsEnabled = tlsEnabled,
            tlsServerName = query["sni"]?.takeIf { it.isNotBlank() },
            tlsAlpn = query["alpn"]?.split(',')?.filter(String::isNotBlank).orEmpty()
        )
    }

    private fun parseTuic(value: String): TuicProfile {
        val uri = URI(value)
        val query = queryMap(uri.rawQuery)
        val host = uri.host ?: throw VpnShareLinkParseException("В TUIC не указан сервер")
        val port = uri.port.takeIf { it in 1..65535 } ?: throw VpnShareLinkParseException("В TUIC не указан порт")
        val userInfo = uri.rawUserInfo.orEmpty().split(':', limit = 2)
        val uuid = decode(userInfo.firstOrNull().orEmpty())
        val password = decode(userInfo.getOrElse(1) { "" })
        if (uuid.isBlank() || password.isBlank()) throw VpnShareLinkParseException("В TUIC нужны UUID и пароль")
        try {
            UUID.fromString(uuid)
        } catch (_: Exception) {
            throw VpnShareLinkParseException("Некорректный UUID TUIC")
        }
        val congestionControl = (query["congestion_control"] ?: "bbr").lowercase()
        if (congestionControl !in setOf("cubic", "new_reno", "bbr")) {
            throw VpnShareLinkParseException("Неподдерживаемый TUIC congestion_control: $congestionControl")
        }
        val udpRelayMode = (query["udp_relay_mode"] ?: "native").lowercase()
        if (udpRelayMode !in setOf("native", "quic")) {
            throw VpnShareLinkParseException("Неподдерживаемый TUIC udp_relay_mode: $udpRelayMode")
        }
        val fragment = fragmentDetails(uri.rawFragment, host)
        return TuicProfile(uuid, password, host, port, fragment.name,
            congestionControl, udpRelayMode,
            query["sni"], query["fp"], query["insecure"] == "1" || query["insecure"].equals("true", true),
            query["alpn"]?.split(',')?.filter(String::isNotBlank).orEmpty(), fragment.description)
    }

    private fun queryMap(raw: String?): Map<String, String> = raw.orEmpty().split('&')
        .filter(String::isNotBlank).associate { item ->
            val index = item.indexOf('=')
            decode(if (index < 0) item else item.substring(0, index)) to
                decode(if (index < 0) "" else item.substring(index + 1))
        }

    private data class FragmentDetails(val name: String, val description: String?)

    /** Happ fragments may append ?serverDescription=<base64> after the visible name. */
    private fun fragmentDetails(rawFragment: String?, fallback: String): FragmentDetails {
        val raw = rawFragment.orEmpty()
        val metadata = Regex("(?i)(?:[?&])serverDescription=([^&]*)").find(raw)
        val visibleRaw = if (metadata == null) raw else raw.substring(0, metadata.range.first)
        val visible = decode(visibleRaw)
        val encodedDescription = metadata?.groupValues?.getOrNull(1)?.takeIf(String::isNotBlank)
        val description = decodeProviderDescription(encodedDescription?.let { runCatching { decode(it) }.getOrDefault(it) })
        return FragmentDetails(bestProviderLabel(fallback, visible, providerNameHintFromDescription(description)), description)
    }

    private fun decode(value: String): String =
        URLDecoder.decode(value.replace("+", "%2B"), StandardCharsets.UTF_8.name())
}
