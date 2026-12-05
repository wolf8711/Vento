package com.vento.vpn.core.profile

import java.util.Base64

/** Parses plain-text or base64-encoded VLESS subscription payloads. */
object VlessSubscriptionParser {
    fun parse(payload: String): List<VlessProfile> = parseEntries(payload).map { it.second }

    fun parseEntries(payload: String): List<Pair<String, VlessProfile>> {
        val raw = payload.trim()
        if (raw.isEmpty()) throw VlessParseException("Подписка пуста")
        val candidates = listOfNotNull(raw, decodeBase64(raw)).distinct()
        var lastError: Exception? = null
        for (candidate in candidates) {
            val links = candidate.lineSequence().map { it.trim() }
                .filter { it.startsWith("vless://", ignoreCase = true) }.toList()
            if (links.isNotEmpty()) {
                val profiles = links.mapNotNull { link ->
                    try { link to VlessUriParser.parse(link) } catch (error: VlessParseException) {
                        lastError = error
                        null
                    }
                }.distinctBy { it.second.id + "@" + it.second.server + ":" + it.second.port }
                if (profiles.isNotEmpty()) return profiles
            }
        }
        throw VlessParseException(lastError?.message ?: "В подписке не найдены поддерживаемые VLESS-ссылки")
    }

    private fun decodeBase64(value: String): String? {
        val compact = value.filterNot { it.isWhitespace() }
        if (compact.isEmpty() || compact.any { !(it.isLetterOrDigit() || it in "+/=_-") }) return null
        return try { String(Base64.getMimeDecoder().decode(compact), Charsets.UTF_8) }
        catch (_: IllegalArgumentException) { null }
    }
}
