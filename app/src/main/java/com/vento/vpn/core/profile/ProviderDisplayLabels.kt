package com.vento.vpn.core.profile

import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

/** A placeholder is not a provider label; never infer country/LTE from endpoint hostnames. */
internal fun isGenericProxyLabel(name: String): Boolean {
    val value = name.trim()
    if (value.isBlank()) return true
    if (value.matches(Regex("(?i)(?:proxy|vless|vmess|trojan|shadowsocks|hysteria2?|tuic|socks5?|http|wireguard|amneziawg)(?:[-_ #]+(?:[0-9]+|hy|hyw|tcp|udp))*"))) return true
    return value.matches(Regex("(?i)(?:no[ _-]*name|unnamed(?:[ _-]+server)?|untitled|без[ _-]*(?:имени|названия)|null|undefined|n/a|server|node|сервер|узел)(?:[ _#-]*[0-9]+)?"))
}

internal fun meaningfulProviderLabel(vararg candidates: String?): String? =
    candidates.filterNotNull().map(String::trim).firstOrNull {
        it.isNotBlank() && it.none(Char::isISOControl) && !it.contains('\uFFFD') && !isGenericProxyLabel(it)
    }

internal val providerLabelFields = listOf(
    "remarks", "remark", "ps", "name", "title", "displayName", "display_name", "profileTitle", "alias", "label"
)

internal fun providerConfigDescription(document: JSONObject): String? =
    meaningfulProviderLabel(
        document.optJSONObject("meta")?.opt("serverDescription") as? String,
        document.opt("serverDescription") as? String,
        document.opt("description") as? String
    )

internal fun providerConfigTitle(document: JSONObject): String? =
    meaningfulProviderLabel(*providerLabelFields.map { document.opt(it) as? String }.toTypedArray(),
        *providerLabelFields.map { document.optJSONObject("meta")?.opt(it) as? String }.toTypedArray(),
        providerConfigDescription(document))

internal fun attachProviderDescription(link: String, description: String?): String {
    if (description.isNullOrBlank() || link.contains("serverDescription=", ignoreCase = true)) return link
    val encoded = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(description.toByteArray(Charsets.UTF_8))
    return if (link.contains('#')) "$link?serverDescription=$encoded" else "$link#?serverDescription=$encoded"
}

/** Metadata may be a readable description or Base64 (Happ). Reject corrupt UTF-8 rather than showing gibberish. */
internal fun decodeProviderDescription(value: String?): String? {
    val raw = value?.trim()?.takeIf(String::isNotEmpty) ?: return null
    val decoded = runCatching {
        val normalized = raw.replace('-', '+').replace('_', '/')
        val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
        val bytes = java.util.Base64.getDecoder().decode(padded)
        StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString()
    }.getOrNull()
    fun valid(text: String?): String? = text?.trim()?.takeIf {
        it.isNotBlank() && it.length <= 2048 && it.none(Char::isISOControl) && !it.contains('\uFFFD')
    }
    return valid(decoded) ?: valid(raw)
}

internal fun bestProviderLabel(fallback: String, vararg candidates: String?): String =
    meaningfulProviderLabel(*candidates.filterNot { it == fallback }.toTypedArray()) ?: fallback
