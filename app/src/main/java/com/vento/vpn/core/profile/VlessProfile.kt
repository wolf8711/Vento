package com.vento.vpn.core.profile

import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.UUID
import org.json.JSONObject

/**
 * Parsed VLESS share-link data. This is a validated profile model, not an engine config.
 * Secrets are deliberately excluded from toString() output.
 */
data class VlessProfile(
    val id: String,
    val server: String,
    val port: Int,
    val name: String,
    val network: String,
    val security: String,
    val flow: String?,
    val serverName: String?,
    val fingerprint: String?,
    val publicKey: String?,
    val shortId: String?,
    val spiderX: String?,
    val path: String?,
    val hostHeader: String?,
    val transportMode: String? = null,
    val serviceName: String?,
    val alpn: List<String>,
    val allowInsecure: Boolean,
    /** Raw decoded XHTTP extra JSON from the share link; retained for engine mapping. */
    val xhttpExtra: String? = null
) {
    override fun toString(): String =
        "VlessProfile(server=$server, port=$port, name=$name, network=$network, security=$security)"
}

class VlessParseException(message: String) : IllegalArgumentException(message)

object VlessUriParser {
    // sing-box represents VLESS RAW as the default TCP stream: no transport object.
    // Normalize Xray's explicit "raw" spelling to that canonical internal value.
    private val supportedNetworks = setOf("tcp", "raw", "ws", "grpc", "httpupgrade", "xhttp")
    private val supportedSecurity = setOf("none", "tls", "reality")

    fun parse(link: String): VlessProfile {
        val value = link.trim()
        if (value.isEmpty()) throw VlessParseException("Пустая VLESS-ссылка")

        val uri = try {
            URI(value)
        } catch (_: Exception) {
            throw VlessParseException("Некорректный формат ссылки")
        }

        if (!uri.scheme.equals("vless", ignoreCase = true)) {
            throw VlessParseException("Поддерживаются только ссылки VLESS")
        }

        val id = decode(uri.rawUserInfo.orEmpty()).substringBefore(':')
        try {
            UUID.fromString(id)
        } catch (_: Exception) {
            throw VlessParseException("В ссылке указан некорректный UUID")
        }

        val server = uri.host?.takeIf { it.isNotBlank() }
            ?: throw VlessParseException("В ссылке не указан адрес сервера")
        val port = uri.port
        if (port !in 1..65535) throw VlessParseException("Некорректный порт сервера")

        val query = parseQuery(uri.rawQuery.orEmpty())
        val rawNetwork = query["type"].orEmpty().ifBlank { "tcp" }.lowercase()
        if (rawNetwork !in supportedNetworks) {
            throw VlessParseException("Транспорт $rawNetwork пока не поддерживается импортёром")
        }
        val network = if (rawNetwork == "raw") "tcp" else rawNetwork

        val security = query["security"].orEmpty().ifBlank { "none" }.lowercase()
        if (security !in supportedSecurity) {
            throw VlessParseException("Тип защиты $security пока не поддерживается импортёром")
        }

        val encryption = query["encryption"].orEmpty().ifBlank { "none" }
        if (encryption != "none") {
            throw VlessParseException("Для VLESS поддерживается только encryption=none")
        }

        val flow = query["flow"]?.takeIf { it.isNotBlank() }
        if (flow != null && flow != "xtls-rprx-vision") {
            throw VlessParseException("VLESS flow $flow пока не поддерживается")
        }
        if (flow == "xtls-rprx-vision") {
            if (network != "tcp") {
                throw VlessParseException("xtls-rprx-vision совместим только с TCP/raw, не с $network")
            }
            if (security != "tls" && security != "reality") {
                throw VlessParseException("xtls-rprx-vision требует TLS или Reality")
            }
        }
        val publicKey = query["pbk"]?.takeIf { it.isNotBlank() }
        val shortId = query["sid"]?.takeIf { it.isNotBlank() }
        if (security == "reality" && publicKey == null) {
            throw VlessParseException("Для Reality в ссылке отсутствует публичный ключ (pbk)")
        }
        if (security == "reality") {
            val decodedKey = try {
                java.util.Base64.getUrlDecoder().decode(publicKey)
            } catch (_: IllegalArgumentException) {
                throw VlessParseException("Некорректный Reality pbk: ожидается Base64URL-ключ")
            }
            if (decodedKey.size != 32) {
                throw VlessParseException("Некорректный Reality pbk: ключ должен содержать 32 байта")
            }
            if (shortId != null && (shortId.length > 16 || !shortId.matches(Regex("[0-9a-fA-F]*")))) {
                throw VlessParseException("Некорректный Reality sid: допускается до 16 шестнадцатеричных символов")
            }
        }

        val path = query["path"]?.takeIf { it.isNotBlank() }
        // Keep the decoded JSON intact; the engine maps only supported XHTTP fields.
        val xhttpExtra = query["extra"]?.takeIf { it.isNotBlank() }
        if (network == "xhttp" && xhttpExtra != null) {
            try {
                JSONObject(xhttpExtra)
            } catch (_: Exception) {
                throw VlessParseException("Некорректный XHTTP extra: ожидается JSON-объект")
            }
        }
        val serviceName = (query["serviceName"] ?: query["service_name"])
            ?.takeIf { it.isNotBlank() }

        return VlessProfile(
            id = id,
            server = server,
            port = port,
            name = decode(uri.rawFragment.orEmpty()).ifBlank { server },
            network = network,
            security = security,
            flow = flow,
            // Xray share links normally use sni; some generators emit
            // serverName/servername. Preserve the explicit TLS name in all
            // three forms instead of silently falling back to the dial host.
            serverName = (query["sni"] ?: query["serverName"] ?: query["servername"])
                ?.takeIf { it.isNotBlank() },
            fingerprint = query["fp"]?.takeIf { it.isNotBlank() } ?: if (security == "reality") "chrome" else null,
            publicKey = publicKey,
            shortId = shortId,
            spiderX = query["spx"]?.takeIf { it.isNotBlank() },
            path = path,
            hostHeader = query["host"]?.takeIf { it.isNotBlank() },
            transportMode = query["mode"]?.takeIf { it.isNotBlank() }?.lowercase(),
            serviceName = serviceName,
            alpn = query["alpn"]?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty(),
            allowInsecure = listOf("allowInsecure", "insecure").any { key ->
                query[key] == "1" || query[key].equals("true", true)
            },
            xhttpExtra = if (network == "xhttp") xhttpExtra else null
        )
    }

    private fun parseQuery(rawQuery: String): Map<String, String> =
        rawQuery.split('&')
            .filter { it.isNotBlank() }
            .associate { item ->
                val separator = item.indexOf('=')
                val key = if (separator >= 0) item.substring(0, separator) else item
                val value = if (separator >= 0) item.substring(separator + 1) else ""
                decode(key) to decode(value)
            }

    private fun decode(value: String): String =
        URLDecoder.decode(value.replace("+", "%2B"), StandardCharsets.UTF_8.name())
}