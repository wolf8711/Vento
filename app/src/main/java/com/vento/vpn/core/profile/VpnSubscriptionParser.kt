package com.vento.vpn.core.profile

/** Plain-text, Base64 and sing-box JSON subscription parser. */
object VpnSubscriptionParser {
    fun parseEntries(payload: String): List<Pair<String, VpnProfile>> {
        val raw = payload.trim()
        require(raw.isNotEmpty()) { "Подписка пуста" }

        // sing-box exports are JSON documents, not newline-delimited share links.
        if (raw.startsWith("{")) {
            val imported = SingBoxConfigImporter.parse(raw)
            return imported.entries.takeIf { it.isNotEmpty() }?.let { return it }
                ?: throw VpnShareLinkParseException(
                    if (imported.skippedTypes.isEmpty()) "В sing-box JSON не найдены поддерживаемые outbound-профили"
                    else "Не удалось импортировать outbound-типы: ${imported.skippedTypes.joinToString()}"
                )
        }

        val candidates = listOfNotNull(raw, decodeBase64(raw)).distinct()
        val accepted = LinkedHashMap<String, Pair<String, VpnProfile>>()
        var lastError: Exception? = null
        for (candidate in candidates) {
            candidate.lineSequence().map(String::trim)
                .filter { it.contains("://") }
                .forEach { link ->
                    try {
                        val profile = VpnShareLinkParser.parse(link)
                        accepted[profile.identity] = link to profile
                    } catch (error: Exception) {
                        lastError = error
                    }
                }
        }
        return accepted.values.toList().takeIf { it.isNotEmpty() }
            ?: throw VpnShareLinkParseException(
                lastError?.message ?: "Не найдены поддерживаемые ссылки VLESS, VMess, Trojan, Shadowsocks, Hysteria, Hysteria2 или TUIC"
            )
    }

    private fun decodeBase64(value: String): String? {
        val compact = value.filterNot(Char::isWhitespace)
        if (compact.isEmpty() || compact.any { !(it.isLetterOrDigit() || it in "+/=_-") }) return null
        return runCatching {
            val normalized = compact.replace('-', '+').replace('_', '/').trimEnd('=')
            val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
            String(java.util.Base64.getDecoder().decode(padded), Charsets.UTF_8)
        }.getOrNull()
    }
}
