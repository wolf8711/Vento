package com.vento.vpn.core.profile

import android.util.Base64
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
            else -> throw VpnShareLinkParseException("Пока поддерживаются ссылки VLESS, VMess и Trojan")
        }
    }

    private fun parseVmess(value: String): VmessProfile {
        val encoded = value.substringAfter("://", "").substringBefore('#').trim()
        if (encoded.isBlank()) throw VpnShareLinkParseException("В VMess-ссылке отсутствуют данные")
        val jsonText = try {
            val normalized = encoded.replace('-', '+').replace('_', '/')
            val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
            String(Base64.decode(padded, Base64.DEFAULT), StandardCharsets.UTF_8)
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
        val alterId = text("aid")?.toIntOrNull()
            ?.takeIf { it >= 0 } ?: throw VpnShareLinkParseException("Некорректный VMess alterId")
        val network = (text("net", "type") ?: "tcp").lowercase()
        if (network !in setOf("tcp", "ws", "grpc", "httpupgrade")) {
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
            cipher=text("scy", "security") ?: "auto", network=network,
            tls=tlsMode == "tls", serverName=text("sni", "serverName") ?: host,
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
        if (network !in setOf("tcp", "ws", "grpc", "httpupgrade")) {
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
            allowInsecure=query["allowInsecure"] == "1" || query["allowInsecure"].equals("true", true)
        )
    }

    private fun decode(value: String): String =
        URLDecoder.decode(value.replace("+", "%2B"), StandardCharsets.UTF_8.name())
}
