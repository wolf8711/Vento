package com.vento.vpn.core.profile

import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.util.UUID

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
    val xhttpExtra: String? = null,
    /** Optional provider-supplied label/description from Happ serverDescription metadata. */
    val description: String? = null
) {
    override fun toString(): String =
        "VlessProfile(server=$server, port=$port, name=$name, network=$network, security=$security)"
}

class VlessParseException(message: String) : IllegalArgumentException(message)

object VlessUriParser {
    // sing-box represents VLESS RAW as the default TCP stream: no transport object.
    // Normalize Xray's explicit "raw" spelling to that canonical internal value.
    private val supportedNetworks = setOf("tcp", "ws", "grpc", "http", "httpupgrade", "xhttp")
    private val supportedSecurity = setOf("none", "tls", "reality")

    fun parse(link: String): VlessProfile {
        val value = link.trim()
        if (value.isEmpty()) throw VlessParseException("Пустая VLESS-ссылка")

        val uri = try {
            URI(escapeShareLabel(value))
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
        val network = when (val type = query["type"].orEmpty().ifBlank { "tcp" }.lowercase()) {
            "raw" -> "tcp"
            "h2" -> "http"
            "splithttp" -> "xhttp"
            else -> type
        }
        if (network !in supportedNetworks) {
            throw VlessParseException("Транспорт $network пока не поддерживается импортёром")
        }

        val security = query["security"].orEmpty().ifBlank { "none" }.lowercase()
        if (security !in supportedSecurity) {
            throw VlessParseException("Тип защиты $security пока не поддерживается импортёром")
        }

        val encryption = query["encryption"].orEmpty().ifBlank { "none" }
        if (encryption != "none") {
            throw VlessParseException("Для VLESS поддерживается только encryption=none")
        }

        val flow = query["flow"]?.takeIf { it.isNotBlank() }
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
        val serviceName = (query["serviceName"] ?: query["service_name"])
            ?.takeIf { it.isNotBlank() }

        return VlessProfile(
            id = id,
            server = server,
            port = port,
            name = displayName(uri.rawFragment, server, parseServerDescription(uri.rawFragment)),
            description = parseServerDescription(uri.rawFragment),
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

    private fun displayName(rawFragment: String?, fallback: String, description: String?): String {
        val raw = rawFragment.orEmpty()
        val metadata = Regex("(?i)[?&]serverDescription=").find(raw)
        val visibleRaw = if (metadata == null) raw else raw.substring(0, metadata.range.first)
        val visible = decode(visibleRaw).ifBlank { fallback }
        val generic = visible.trim().matches(Regex("(?i)proxy(?:\\s*#?\\s*\\d+)?"))
        return if (generic && !description.isNullOrBlank()) description else visible
    }

    private fun parseServerDescription(rawFragment: String?): String? {
        val raw = rawFragment ?: return null
        val match = Regex("(?i)(?:[?&])serverDescription=([^&]*)").find(raw) ?: return null
        val encoded = match.groupValues.getOrNull(1)?.takeIf(String::isNotBlank) ?: return null
        val urlDecoded = runCatching { decode(encoded) }.getOrDefault(encoded)
        val decoded = runCatching {
            val normalized = urlDecoded.replace('-', '+').replace('_', '/')
            val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
            String(java.util.Base64.getDecoder().decode(padded), StandardCharsets.UTF_8)
        }.getOrNull()
        val value = decoded?.takeIf { candidate ->
            candidate.isNotBlank() && candidate.length <= 512 && candidate.none(Char::isISOControl)
        } ?: urlDecoded
        return value.trim().takeIf { it.isNotBlank() && it.length <= 512 && it.none(Char::isISOControl) }
    }

    private fun decode(value: String): String =
        URLDecoder.decode(value.replace("+", "%2B"), StandardCharsets.UTF_8.name())
}
/** Repair only a provider's display fragment. Leave authority, query and valid escapes untouched. */
internal fun escapeShareLabel(link: String): String {
    val hash = link.indexOf('#')
    if (hash < 0) return link
    val label = link.substring(hash + 1)
    return link.substring(0, hash + 1) + buildString {
        label.forEachIndexed { index, c ->
            val literalPercent = c == '%' && (index + 2 >= label.length ||
                label[index + 1].digitToIntOrNull(16) == null || label[index + 2].digitToIntOrNull(16) == null)
            when {
                literalPercent -> append("%25")
                c.isWhitespace() || c.isISOControl() || c in "#\"<>\\^`{|}" ->
                    append(java.net.URLEncoder.encode(c.toString(), "UTF-8").replace("+", "%20"))
                else -> append(c)
            }
        }
    }
}
