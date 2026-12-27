package com.vento.vpn.core.profile

import java.net.URL

/**
 * Shared remote-subscription import stage. Clash/Mihomo HTTP proxy-providers
 * are resolved before parsing so Home, Profiles and every refresh path see the
 * same complete node set. A provider failure aborts the refresh before storage
 * is touched, preserving the previous subscription contents.
 */
object SubscriptionImportPipeline {
    private const val MAX_PROVIDERS = 16
    private const val MAX_TOTAL_PROVIDER_BYTES = 20 * 1024 * 1024

    fun parseDetailed(
        payload: String,
        sourceUrl: String? = null,
        requestHeaders: Map<String, String> = emptyMap(),
        // Provided by Android at the import entry point. Never construct an
        // unbound network client for a nested provider.
        downloadProvider: ((String, Map<String, String>) -> SubscriptionFetchResult)? = null
    ): VpnSubscriptionParser.ParsedSubscription {
        // Decode metadata/Base64 envelopes before looking for root proxy-providers.
        val normalizedConfig = VpnSubscriptionParser.structuredImportCandidates(payload)
            .firstOrNull(ClashYamlImporter::looksLikeConfig)
        // Discover remote providers even for pasted/file imports. If the source
        // has no usable base URL, relative references must fail closed instead of
        // silently importing only the inline proxies from a mixed document.
        val providerUrls = normalizedConfig?.let(ClashYamlImporter::providerUrls).orEmpty()

        if (providerUrls.isEmpty()) return VpnSubscriptionParser.parseDetailed(payload)
        require(providerUrls.size <= MAX_PROVIDERS) {
            "В Clash/Mihomo YAML слишком много proxy-providers (максимум $MAX_PROVIDERS)"
        }

        val providerPayloads = linkedMapOf<String, String>()
        var totalProviderBytes = 0
        providerUrls.forEach { (name, rawUrl) ->
            val providerUrl = resolveSubscriptionProviderUrl(sourceUrl, rawUrl)
            // Provider URLs may point to another host. Keep installation/device
            // identity out of these requests; only explicitly configured provider
            // credentials and non-identifying headers may accompany the User-Agent.
            val configuredHeaders = ClashYamlImporter.providerHeaders(normalizedConfig!!)[name].orEmpty()
            val providerHeaders = safeProviderRequestHeaders(requestHeaders) + configuredHeaders
            val body = runCatching {
                requireNotNull(downloadProvider) { "Не выбрана сеть вложенного proxy-provider" }
                    .invoke(providerUrl.toExternalForm(), providerHeaders).payload
            }.getOrElse {
                throw VpnShareLinkParseException(
                    "Не удалось загрузить Clash/Mihomo proxy-provider. Предыдущий список серверов сохранён; повторите обновление."
                )
            }
            totalProviderBytes += body.toByteArray(Charsets.UTF_8).size
            if (totalProviderBytes > MAX_TOTAL_PROVIDER_BYTES) {
                throw VpnShareLinkParseException("Общий размер Clash/Mihomo proxy-providers превышает 20 МБ; прежний список серверов сохранён.")
            }
            providerPayloads[name] = body
        }
        return try {
            VpnSubscriptionParser.parseDetailed(payload, providerPayloads)
        } catch (error: VpnShareLinkParseException) {
            throw error
        } catch (_: Exception) {
            throw VpnShareLinkParseException("Не удалось обработать Clash/Mihomo proxy-providers")
        }
    }
}


/**
 * Resolve provider references against the effective (post-redirect) document URL.
 * Absolute HTTPS URLs also work for pasted/local documents; relative references
 * without a source URL are rejected so a mixed import cannot silently lose nodes.
 */
internal fun resolveSubscriptionProviderUrl(sourceUrl: String?, rawUrl: String): URL {
    // Absolute provider URLs do not need a document base (file/pasted YAML
    // passes its text as sourceUrl in some UI paths). Only relative references
    // depend on the effective URL of the fetched subscription document.
    val absoluteUrl = runCatching { URL(rawUrl) }.getOrNull()
    val providerUrl = absoluteUrl ?: runCatching {
        if (sourceUrl.isNullOrBlank()) throw IllegalArgumentException("Missing provider URL base")
        URL(URL(sourceUrl), rawUrl)
    }.getOrElse {
        throw VpnShareLinkParseException("Некорректный адрес Clash/Mihomo proxy-provider")
    }
    if (!providerUrl.protocol.equals("https", true) || providerUrl.host.isBlank() ||
        runCatching { providerUrl.toURI().userInfo != null }.getOrDefault(true)) {
        throw VpnShareLinkParseException(
            "Для Clash/Mihomo proxy-providers разрешены только HTTPS-адреса без встроенных учётных данных"
        )
    }
    return providerUrl
}

/** Only a non-device-identifying User-Agent may be sent to external provider hosts. */
internal fun safeProviderRequestHeaders(headers: Map<String, String>): Map<String, String> =
    headers.filterKeys { it.equals("User-Agent", ignoreCase = true) }
