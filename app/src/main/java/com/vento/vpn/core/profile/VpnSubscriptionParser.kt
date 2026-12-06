package com.vento.vpn.core.profile

/** Plain-text and Base64 subscription parser for the protocols currently imported by Vento. */
object VpnSubscriptionParser {
    fun parseEntries(payload: String): List<Pair<String, VpnProfile>> {
        val raw = payload.trim()
        require(raw.isNotEmpty()) { "Подписка пуста" }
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
                lastError?.message ?: "Не найдены поддерживаемые ссылки VLESS, VMess или Trojan"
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
