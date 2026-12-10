package com.vento.vpn.core.profile

import java.net.HttpURLConnection
import java.net.URL

data class SubscriptionFetchResult(
    val payload: String,
    val uploadBytes: Long?,
    val downloadBytes: Long?,
    val totalBytes: Long?,
    val expiresAtEpochSeconds: Long?,
    val title: String?,
    val description: String?,
    val supportUrl: String?,
    val webPageUrl: String?,
    val renewUrl: String?,
    val updateIntervalHours: Long?,
    val fetchedAtEpochMillis: Long = System.currentTimeMillis()
) {
    val usedBytes: Long? get() = if (uploadBytes != null && downloadBytes != null) uploadBytes + downloadBytes else null
}

/** HTTPS-only subscription downloader. Reads standard subscription-userinfo metadata when supplied. */
class VlessSubscriptionClient {
    fun download(address: String): String = downloadWithMetadata(address).payload

    fun downloadWithMetadata(address: String): SubscriptionFetchResult {
        require(address.startsWith("https://", true)) { "Подписка должна использовать HTTPS" }
        var current = URL(address)
        repeat(4) {
            require(current.protocol.equals("https", true)) { "Разрешены только HTTPS-переадресации" }
            val connection = (current.openConnection() as HttpURLConnection).apply {
                connectTimeout = 15000
                readTimeout = 20000
                instanceFollowRedirects = false
                setRequestProperty("User-Agent", "VentoVPN/0.2")
                setRequestProperty("Accept", "text/plain, application/json, */*")
            }
            try {
                val code = connection.responseCode
                if (code in 300..399) {
                    val location = connection.getHeaderField("Location") ?: error("Переадресация без адреса")
                    current = URL(current, location)
                    require(current.protocol.equals("https", true)) { "Небезопасная HTTP-переадресация запрещена" }
                } else {
                    if (code !in 200..299) error("Сервер подписки ответил HTTP $code")
                    val info = parseUserInfo(connection.getHeaderField("subscription-userinfo")
                        ?: connection.getHeaderField("Subscription-Userinfo"))
                    val bytes = connection.inputStream.use { input ->
                        val output = java.io.ByteArrayOutputStream()
                        val buffer = ByteArray(8192)
                        var total = 0
                        while (true) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            total += count
                            require(total <= 2 * 1024 * 1024) { "Файл подписки больше 2 МБ" }
                            output.write(buffer, 0, count)
                        }
                        output.toByteArray()
                    }
                    return SubscriptionFetchResult(
                        payload = String(bytes, Charsets.UTF_8),
                        uploadBytes = info["upload"],
                        downloadBytes = info["download"],
                        totalBytes = info["total"],
                        expiresAtEpochSeconds = info["expire"],
                        title = firstHeader(connection, "profile-title", "subscription-name", "x-subscription-name")
                            ?.let(::cleanMetadataValue) ?: extractPayloadMetadata(String(bytes, Charsets.UTF_8)).first,
                        description = firstHeader(connection, "profile-description", "subscription-description", "announce", "x-subscription-description")
                            ?.let(::cleanMetadataValue) ?: extractPayloadMetadata(String(bytes, Charsets.UTF_8)).second,
                        supportUrl = safeWebUrl(firstHeader(connection, "support-url")),
                        webPageUrl = safeWebUrl(firstHeader(connection, "profile-web-page-url", "web-page-url")),
                        renewUrl = safeWebUrl(firstHeader(connection, "renew-url", "payment-url", "subscription-renew-url", "subscription-payment-url")),
                        updateIntervalHours = parseUpdateInterval(
                            firstHeader(connection, "profile-update-interval", "x-profile-update-interval")
                                ?: extractPayloadUpdateInterval(String(bytes, Charsets.UTF_8))
                        )
                    )
                }
            } finally { connection.disconnect() }
        }
        error("Слишком много переадресаций подписки")
    }

    private fun firstHeader(connection: HttpURLConnection, vararg names: String): String? =
        names.asSequence()
            .mapNotNull { name -> connection.getHeaderField(name) }
            .mapNotNull(::cleanMetadataValue)
            .firstOrNull()

    private fun cleanMetadataValue(raw: String): String? {
        val value = raw.trim().removePrefix("\\uFEFF").trim()
        if (value.isBlank() || value.length > 500) return null
        if (value.startsWith("base64:", true)) {
            val encoded = value.substringAfter(':').trim()
            val decoded = runCatching {
                String(java.util.Base64.getDecoder().decode(encoded), Charsets.UTF_8).trim()
            }.getOrNull()
            return decoded?.takeIf { it.isNotBlank() && it.length <= 120 && it.none(Char::isISOControl) }
        }
        if (value.startsWith("http://") || value.startsWith("https://")) return null
        if (value.startsWith("vless://") || value.startsWith("vmess://") || value.startsWith("trojan://")) return null
        return value.takeIf { it.length <= 160 && it.none(Char::isISOControl) }
    }

    private fun extractPayloadMetadata(payload: String): Pair<String?, String?> {
        val candidates = ArrayList<String>()
        candidates += payload
        if (payload.length <= 2 * 1024 * 1024) {
            val compact = payload.trim()
            if (compact.isNotEmpty() && compact.length % 4 == 0) {
                runCatching {
                    candidates += String(java.util.Base64.getMimeDecoder().decode(compact), Charsets.UTF_8)
                }
            }
        }
        var title: String? = null
        var description: String? = null
        val titleKeys = setOf("profile-title", "profile-name", "subscription-name", "name", "title", "remarks")
        val descriptionKeys = setOf("profile-description", "subscription-description", "description", "announce", "announcement")
        for (candidate in candidates) {
            for (line in candidate.lineSequence().take(200)) {
                val trimmed = line.trim().removePrefix("\\uFEFF")
                val comment = trimmed.removePrefix("#").removePrefix(";").removePrefix("//").trim()
                val separator = comment.indexOfAny(charArrayOf('=', ':'))
                if (separator <= 0) continue
                val key = comment.substring(0, separator).trim().lowercase()
                val value = cleanMetadataValue(comment.substring(separator + 1)) ?: continue
                if (title == null && key in titleKeys) title = value
                if (description == null && key in descriptionKeys) description = value
            }
        }
        return title to description
    }

    private fun extractPayloadUpdateInterval(payload: String): String? {
        val candidates = ArrayList<String>()
        candidates += payload
        val compact = payload.trim()
        if (compact.isNotEmpty() && compact.length <= 2 * 1024 * 1024 && compact.length % 4 == 0) {
            runCatching {
                candidates += String(java.util.Base64.getMimeDecoder().decode(compact), Charsets.UTF_8)
            }
        }
        for (candidate in candidates) {
            for (line in candidate.lineSequence().take(200)) {
                val value = line.trim().removePrefix("#").removePrefix(";").trim()
                val separator = value.indexOfAny(charArrayOf('=', ':'))
                if (separator <= 0) continue
                val key = value.substring(0, separator).trim().lowercase()
                if (key == "profile-update-interval") return value.substring(separator + 1).trim()
            }
        }
        return null
    }

    private fun safeWebUrl(raw: String?): String? =
        raw?.trim()?.takeIf { it.length <= 2048 && (it.startsWith("https://", true) || it.startsWith("http://", true)) }

    private fun parseUpdateInterval(raw: String?): Long? =
        raw?.trim()?.toLongOrNull()?.takeIf { it in 1L..720L }

    private fun parseUserInfo(header: String?): Map<String, Long> {
        if (header.isNullOrBlank()) return emptyMap()
        return header.split(';').mapNotNull { item ->
            val parts = item.trim().split('=', limit = 2)
            if (parts.size != 2) return@mapNotNull null
            val key = parts[0].trim().lowercase()
            if (key !in setOf("upload", "download", "total", "expire")) return@mapNotNull null
            parts[1].trim().toLongOrNull()?.let { key to it }
        }.toMap()
    }
}
