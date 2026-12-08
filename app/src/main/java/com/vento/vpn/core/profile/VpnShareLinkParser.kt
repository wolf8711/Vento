package com.vento.vpn.core.profile

import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.UUID

class VpnShareLinkParseException(message: String) : IllegalArgumentException(message)

/** Dispatches share links without changing the existing VLESS parser. */
object VpnShareLinkParser {
    fun parse(link: String): VpnProfile {
        val value = link.trim()
        require(value.isNotEmpty()) { "Пустая ссылка профиля" }
        val scheme = value.substringBefore("://", "").lowercase()
        return when (scheme) {
            "vless" -> VlessVpnProfile(VlessUriParser.parse(value))
            "vmess" -> parseVmess(value)
            "trojan" -> parseTrojan(value)
            "ss" -> parseShadowsocks(value)
            "hysteria" -> parseHysteria(value)
            "hysteria2", "hy2" -> parseHysteria2(value)
            "tuic" -> parseTuic(value)
            else -> throw VpnShareLinkParseException("Поддерживаются VLESS, VMess, Trojan, Shadowsocks, Hysteria, Hysteria2 и TUIC")
        }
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
        val portName = json.optString("ps").ifBlank { server }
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
            alpn=text("alpn")?.split(',')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty()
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
            name=decode(uri.rawFragment.orEmpty()).ifBlank { server },
            serverName=query["sni"] ?: query["peer"],
            fingerprint=query["fp"], network=network,
            path=query["path"], host=query["host"],
            serviceName=query["serviceName"] ?: query["service_name"],
            alpn=query["alpn"]?.split(',')?.map(String::trim)?.filter(String::isNotEmpty).orEmpty(),
            allowInsecure=query["allowInsecure"] == "1" || query["allowInsecure"].equals("true", true),
            tlsEnabled=!query["security"].equals("none", true)
        )
    }


    private fun parseShadowsocks(value: String): ShadowsocksProfile {
        val uri = try { URI(value) } catch (_: Exception) {
            throw VpnShareLinkParseException("Некорректная Shadowsocks-ссылка")
        }
        val fragment = decode(uri.rawFragment.orEmpty())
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
        val host = uri.host ?: throw VpnShareLinkParseException("В Shadowsocks не указан сервер")
        val port = uri.port.takeIf { it in 1..65535 } ?: throw VpnShareLinkParseException("Некорректный порт Shadowsocks")
        return ShadowsocksProfile(method, password, host, port, fragment.ifBlank { host })
    }

    private fun parseHysteria(value: String): HysteriaProfile {
        val uri = URI(value)
        val query = queryMap(uri.rawQuery)
        val host = uri.host ?: throw VpnShareLinkParseException("В Hysteria не указан сервер")
        val port = uri.port.takeIf { it in 1..65535 } ?: 443
        val auth = decode(uri.rawUserInfo.orEmpty()).ifBlank { query["auth"] ?: query["auth_str"].orEmpty() }
        if (auth.isBlank()) throw VpnShareLinkParseException("В Hysteria не указан auth")
        return HysteriaProfile(auth, host, port, decode(uri.rawFragment.orEmpty()).ifBlank { host },
            query["obfs"], query["obfsParam"] ?: query["obfs-password"],
            query["upmbps"]?.toIntOrNull(), query["downmbps"]?.toIntOrNull(),
            query["sni"], query["fp"], query["insecure"] == "1" || query["insecure"].equals("true", true),
            query["alpn"]?.split(',')?.filter(String::isNotBlank).orEmpty())
    }

    private fun parseHysteria2(value: String): Hysteria2Profile {
        val uri = URI(value)
        val query = queryMap(uri.rawQuery)
        val host = uri.host ?: throw VpnShareLinkParseException("В Hysteria2 не указан сервер")
        val port = uri.port.takeIf { it in 1..65535 } ?: 443
        val password = decode(uri.rawUserInfo.orEmpty()).ifBlank { query["password"].orEmpty() }
        if (password.isBlank()) throw VpnShareLinkParseException("В Hysteria2 не указан пароль")
        return Hysteria2Profile(password, host, port, decode(uri.rawFragment.orEmpty()).ifBlank { host },
            query["obfs"], query["obfs-password"] ?: query["obfsPassword"],
            query["sni"], query["fp"], query["insecure"] == "1" || query["insecure"].equals("true", true),
            query["alpn"]?.split(',')?.filter(String::isNotBlank).orEmpty())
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
        return TuicProfile(uuid, password, host, port, decode(uri.rawFragment.orEmpty()).ifBlank { host },
            query["congestion_control"] ?: "bbr", query["udp_relay_mode"] ?: "native",
            query["sni"], query["fp"], query["insecure"] == "1" || query["insecure"].equals("true", true),
            query["alpn"]?.split(',')?.filter(String::isNotBlank).orEmpty())
    }

    private fun queryMap(raw: String?): Map<String, String> = raw.orEmpty().split('&')
        .filter(String::isNotBlank).associate { item ->
            val index = item.indexOf('=')
            decode(if (index < 0) item else item.substring(0, index)) to
                decode(if (index < 0) "" else item.substring(index + 1))
        }

    private fun decode(value: String): String =
        URLDecoder.decode(value.replace("+", "%2B"), StandardCharsets.UTF_8.name())
}
