package com.vento.vpn.core.profile

import android.util.Base64

/** Parses plain-text or base64-encoded VLESS subscription payloads. */
object VlessSubscriptionParser {
    fun parse(payload: String): List<VlessProfile> {
        val raw = payload.trim()
        require(raw.isNotEmpty()) { "Подписка пуста" }
        val candidates = sequenceOf(raw, decodeBase64(raw)).filterNotNull()
        var lastError: Exception? = null
        for (candidate in candidates) {
            val links = candidate.lineSequence().map { it.trim() }
                .filter { it.startsWith("vless://", ignoreCase = true) }.toList()
            if (links.isNotEmpty()) {
                val profiles = links.mapNotNull { link ->
                    try { VlessUriParser.parse(link) } catch (error: VlessParseException) {
                        lastError = error
                        null
                    }
                }
                if (profiles.isNotEmpty()) return profiles.distinctBy { it.id + "@" + it.server + ":" + it.port }
            }
        }
        throw VlessParseException(lastError?.message ?: "В подписке не найдены поддерживаемые VLESS-ссылки")
    }

    private fun decodeBase64(value: String): String? {
        val compact = value.filterNot { it.isWhitespace() }
        if (compact.isEmpty() || compact.any { !(it.isLetterOrDigit() || it in "+/= -_") }) return null
        return try {
            String(Base64.decode(compact.replace('-', '+').replace('_', '/'), Base64.DEFAULT), Charsets.UTF_8)
        } catch (_: IllegalArgumentException) { null }
    }
}
