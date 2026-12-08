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
                        title = firstHeader(connection, "profile-title", "subscription-name", "x-subscription-name"),
                        description = firstHeader(connection, "profile-description", "subscription-description", "announce", "x-subscription-description"),
                        supportUrl = firstHeader(connection, "support-url", "profile-web-page-url", "web-page-url")
                    )
                }
            } finally { connection.disconnect() }
        }
        error("Слишком много переадресаций подписки")
    }

    private fun firstHeader(connection: HttpURLConnection, vararg names: String): String? =
        names.asSequence()
            .mapNotNull { name -> connection.getHeaderField(name) }
            .map { it.trim() }
            .firstOrNull { it.isNotBlank() && it.length <= 500 }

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
