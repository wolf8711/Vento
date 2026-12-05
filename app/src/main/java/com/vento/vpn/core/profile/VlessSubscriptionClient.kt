package com.vento.vpn.core.profile

import java.net.HttpURLConnection
import java.net.URL

/** HTTPS-only subscription downloader with bounded response size and redirect validation. */
class VlessSubscriptionClient {
    fun download(address: String): String {
        require(address.startsWith("https://", true)) { "Подписка должна использовать HTTPS" }
        var current = URL(address)
        repeat(4) {
            require(current.protocol.equals("https", true)) { "Разрешены только HTTPS-переадресации" }
            val connection = (current.openConnection() as HttpURLConnection).apply {
                connectTimeout = 15000
                readTimeout = 20000
                instanceFollowRedirects = false
                setRequestProperty("User-Agent", "VentoVPN/0.2")
            }
            try {
                val code = connection.responseCode
                if (code in 300..399) {
                    val location = connection.getHeaderField("Location") ?: error("Переадресация без адреса")
                    current = URL(current, location)
                    require(current.protocol.equals("https", true)) { "Небезопасная HTTP-переадресация запрещена" }
                } else {
                    if (code !in 200..299) error("Сервер подписки ответил HTTP $code")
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
                    return String(bytes, Charsets.UTF_8)
                }
            } finally { connection.disconnect() }
        }
        error("Слишком много переадресаций подписки")
    }
}
