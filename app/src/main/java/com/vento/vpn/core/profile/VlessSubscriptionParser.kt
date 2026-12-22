package com.vento.vpn.core.profile


/** Parses plain-text or base64-encoded VLESS subscription payloads. */
object VlessSubscriptionParser {
    private fun appendPart(target: StringBuilder, key: String, value: String?) {
        val normalized = value?.trim().orEmpty()
        if (normalized.isNotEmpty()) target.append('|').append(key).append('=').append(normalized)
    }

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
                }.distinctBy { (_, profile) ->
                    buildString {
                        append(profile.id).append('@').append(profile.server).append(':').append(profile.port)
                        append('|').append(profile.network).append('|').append(profile.security)
                        appendPart(this, "flow", profile.flow)
                        appendPart(this, "path", profile.path)
                        appendPart(this, "host", profile.hostHeader)
                        appendPart(this, "svc", profile.serviceName)
                        appendPart(this, "sni", profile.serverName)
                        appendPart(this, "fp", profile.fingerprint)
                        appendPart(this, "pbk", profile.publicKey)
                        appendPart(this, "sid", profile.shortId)
                        appendPart(this, "spx", profile.spiderX)
                        appendPart(this, "mode", profile.transportMode)
                        if (profile.alpn.isNotEmpty()) append("|alpn=").append(profile.alpn.joinToString(","))
                        append("|insecure=").append(profile.allowInsecure)
                        appendPart(this, "xhttp", profile.xhttpExtra)
                    }
                }
                if (profiles.isNotEmpty()) return profiles
            }
        }
        throw VlessParseException(lastError?.message ?: "В подписке не найдены поддерживаемые VLESS-ссылки")
    }

    private fun decodeBase64(value: String): String? {
        val compact = value.filterNot { it.isWhitespace() }
        if (compact.isEmpty() || compact.any { !(it.isLetterOrDigit() || it in "+/=_-") }) return null
        return try {
            val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            val normalized = compact.replace('-', '+').replace('_', '/').trimEnd('=')
            val output = java.io.ByteArrayOutputStream()
            var accumulator = 0
            var bits = 0
            for (char in normalized) {
                val value = alphabet.indexOf(char)
                if (value < 0) return null
                accumulator = (accumulator shl 6) or value
                bits += 6
                if (bits >= 8) { bits -= 8; output.write((accumulator shr bits) and 0xff) }
            }
            String(output.toByteArray(), Charsets.UTF_8)
        } catch (_: Exception) { null }
    }
}
