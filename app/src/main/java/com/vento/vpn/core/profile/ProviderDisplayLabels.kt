package com.vento.vpn.core.profile

import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

/** A placeholder is not a provider label; never infer country/LTE from endpoint hostnames. */
private val GENERIC_WIRE_TAG_PATTERN = Regex("(?i)auto[-_]cdn[-_]wire[-_]\\d+[-_]?")
private val GENERIC_PROTOCOL_TAG_PATTERN = Regex("(?i)(?:proxy|vless|vmess|trojan|shadowsocks|hysteria2?|tuic|socks5?|http|wireguard|amneziawg)(?:[-_ #]+(?:[0-9]+|hy|hyw|tcp|udp))*")
private val GENERIC_PLACEHOLDER_PATTERN = Regex("(?i)(?:no[ _-]*name|unnamed(?:[ _-]+server)?|untitled|без[ _-]*(?:имени|названия)|null|undefined|n/a|server|node|сервер|узел)(?:[ _#-]*[0-9]+)?")

internal fun isGenericProxyLabel(name: String): Boolean {
    val value = name.trim()
    if (value.isBlank()) return true
    // Technical Xray tags and provider instructions are not display titles.
    if (value.matches(GENERIC_WIRE_TAG_PATTERN)) return true
    val normalized = value.lowercase()
    if (normalized.startsWith("подбирает") || normalized.startsWith("выбирает") ||
        normalized.startsWith("автоматически подбирает") || normalized.startsWith("selects the") ||
        normalized.startsWith("chooses the") || normalized.startsWith("automatically selects")) return true
    if (value.matches(GENERIC_PROTOCOL_TAG_PATTERN)) return true
    return value.matches(GENERIC_PLACEHOLDER_PATTERN)
}

internal fun meaningfulProviderLabel(vararg candidates: String?): String? =
    candidates.filterNotNull().map(String::trim).firstOrNull {
        it.isNotBlank() && it.none(Char::isISOControl) && !it.contains('\uFFFD') && !isGenericProxyLabel(it)
    }

internal val providerLabelFields = listOf(
    "remarks", "remark", "ps", "name", "title", "displayName", "display_name", "profileTitle", "alias", "label"
)

internal fun providerConfigDescription(document: JSONObject): String? =
    listOfNotNull(
        document.optJSONObject("meta")?.opt("serverDescription") as? String,
        document.opt("serverDescription") as? String,
        document.opt("description") as? String
    ).mapNotNull(::cleanProviderDescription).firstOrNull()

/** The documented JSON server title is remarks/name, not meta.serverDescription. */
internal fun explicitProviderConfigTitle(document: JSONObject): String? =
    meaningfulProviderLabel(*providerLabelFields.map { document.opt(it) as? String }.toTypedArray(),
        *providerLabelFields.map { document.optJSONObject("meta")?.opt(it) as? String }.toTypedArray())

internal fun providerNameHintFromDescription(value: String?): String? =
    meaningfulProviderLabel(value)?.takeIf { it.length <= 80 && !it.endsWith('.') && !it.endsWith('!') }

internal fun cleanProviderDescription(value: String?): String? =
    value?.replace("\r\n", "\n")?.replace('\r', '\n')?.trim()?.takeIf {
        it.isNotBlank() && it.length <= 2048 &&
            it.none { ch -> ch.isISOControl() && ch != '\n' && ch != '\t' } && !it.contains('\uFFFD')
    }

internal fun providerConfigTitle(document: JSONObject): String? =
    explicitProviderConfigTitle(document) ?: providerNameHintFromDescription(providerConfigDescription(document))

internal fun isAutomaticDocumentTitle(title: String?): Boolean {
    val label = title.orEmpty().lowercase()
    return label.contains("авто") || label.contains("auto") || label.contains("минимальный пинг") ||
        label.contains("самый быстрый") || label.contains("fastest") || label.contains("least ping")
}

/** Keep the actual provider title in the saved share link, keeping metadata and identity unchanged. */
internal fun renameImportedEntry(entry: Pair<String, VpnProfile>, label: String): Pair<String, VpnProfile> {
    val (raw, profile) = entry
    if (profile.name == label) return entry
    val named = profile.withDisplayName(label)
    val escaped = java.net.URLEncoder.encode(label, "UTF-8").replace("+", "%20")
    val originalFragment = raw.substringAfter('#', "")
    val metadataStart = Regex("(?i)[?&]serverDescription=").find(originalFragment)?.range?.first
    val metadata = metadataStart?.let(originalFragment::substring).orEmpty()
    val candidate = if (raw.startsWith("vmess://", true)) {
        runCatching {
            val encoded = raw.substringAfter("://").substringBefore('#')
                .replace('-', '+').replace('_', '/')
            val padded = encoded + "=".repeat((4 - encoded.length % 4) % 4)
            val json = JSONObject(String(java.util.Base64.getDecoder().decode(padded), Charsets.UTF_8))
            json.put("ps", label)
            "vmess://" + java.util.Base64.getEncoder().withoutPadding().encodeToString(json.toString().toByteArray(Charsets.UTF_8)) +
                "#" + escaped + metadata
        }.getOrElse { raw }
    } else if (raw.contains("://")) raw.substringBefore('#') + "#" + escaped + metadata else "# $label\n$raw"
    val reparsed = runCatching { VpnShareLinkParser.parse(candidate) }.getOrNull()
    return if (reparsed != null && reparsed.identity == profile.identity && reparsed.name == label) candidate to named else raw to named
}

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
    return cleanProviderDescription(decoded) ?: cleanProviderDescription(raw)
}

internal fun bestProviderLabel(fallback: String, vararg candidates: String?): String =
    meaningfulProviderLabel(*candidates.filterNot { it == fallback }.toTypedArray()) ?: fallback

/** Provider separators sometimes include a globe/flag or emoji variation selector. */
internal fun sectionMarkerDirection(title: String?): Char? {
    val label = title.orEmpty().replace("\uFE0F", "").replace("\uFE0E", "").trim()
    val start = label.indexOfFirst { it == '▼' || it == '▲' }
    if (start < 0 || label.length - start < 3 || label.take(start).any { it.isLetterOrDigit() }) return null
    return label[start].takeIf { label.last() == it }
}

internal fun isSectionHeaderTitle(title: String?): Boolean = sectionMarkerDirection(title) != null

/** Unsupported provider publications are metadata only: no synthetic endpoint,
 * no share-link credentials and no eligible AUTO member. */
internal fun unavailableProviderGroup(tag: String, name: String?, protocol: String?, format: String,
    description: String? = null, reason: String = "Параметры не поддерживаются"): SingBoxConfigImporter.Group {
    val title = name?.trim()?.takeIf { it.isNotBlank() && it.length <= 512 && it.none(Char::isISOControl) }
        ?: "Запись без названия"
    val hint = protocol?.trim()?.lowercase()?.takeIf { it.matches(Regex("[a-z0-9+_-]{1,32}")) }
    return SingBoxConfigImporter.Group(tag, title, "provider-unavailable", emptyList(), null,
        description = cleanProviderDescription(description), protocolHint = hint, sourceFormat = format,
        unavailableReason = reason)
}

internal fun unavailableUriPublication(tag: String, link: String, explicitTitle: String? = null): SingBoxConfigImporter.Group {
    val raw = link.substringAfter('#', "")
    val descriptionPart = Regex("(?i)[?&]serverDescription=([^&]*)").find(raw)
    fun decoded(value: String) = runCatching { java.net.URLDecoder.decode(value.replace("+", "%2B"), "UTF-8") }.getOrNull()
    val label = decoded(raw.substring(0, descriptionPart?.range?.first ?: raw.length))
    val description = descriptionPart?.groupValues?.getOrNull(1)?.let(::decoded)?.let(::decodeProviderDescription)
    return unavailableProviderGroup(tag, explicitTitle ?: label, link.substringBefore("://", ""), "URI", description)
}
