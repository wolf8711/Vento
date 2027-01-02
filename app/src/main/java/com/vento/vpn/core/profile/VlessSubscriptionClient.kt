package com.vento.vpn.core.profile

import com.vento.vpn.BuildConfig
import okhttp3.Dns
import okhttp3.Headers
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit

/**
 * Resolves once per OkHttp connection attempt and returns only globally routable
 * addresses. OkHttp connects to these exact returned addresses, avoiding a second
 * DNS lookup between validation and socket creation.
 */
internal class PublicOnlySubscriptionDns(private val resolve: (String) -> List<InetAddress>) : Dns {
    override fun lookup(hostname: String): List<InetAddress> {
        val resolved = resolve(hostname)
        if (resolved.isEmpty() || resolved.any { !isPublicInternetAddress(it) }) {
            throw UnknownHostException("Subscription host resolves to a non-public address")
        }
        return resolved
    }
}

internal fun isPublicInternetAddress(address: InetAddress): Boolean {
    if (address.isAnyLocalAddress || address.isLoopbackAddress ||
        address.isLinkLocalAddress || address.isSiteLocalAddress ||
        address.isMulticastAddress) return false
    val b = address.address.map { it.toInt() and 0xff }
    if (b.size == 4) {
        val a = b[0]; val second = b[1]; val third = b[2]
        return when {
            a == 0 || a == 10 || a == 127 || a >= 224 -> false
            a == 100 && second in 64..127 -> false // shared address space
            a == 169 && second == 254 -> false
            a == 172 && second in 16..31 -> false
            a == 192 && second == 0 && third == 0 -> false
            a == 192 && second == 0 && third == 2 -> false
            a == 192 && second == 88 && third == 99 -> false
            a == 192 && second == 168 -> false
            a == 198 && second in 18..19 -> false
            a == 198 && second == 51 && third == 100 -> false
            a == 203 && second == 0 && third == 113 -> false
            else -> true
        }
    }
    if (b.size != 16) return false
    // Accept only IPv6 global-unicast space (2000::/3), with special-use
    // protocol/documentation ranges excluded below.
    if ((b[0] and 0xe0) != 0x20) return false
    if (b[0] == 0x20 && b[1] == 0x01) {
        // IANA 2001::/23 is non-global except for explicitly allocated global anycast/service prefixes.
        if (b[2] <= 0x01) {
            val globalException =
                // PCP, TURN, and DNS-SD anycast host addresses.
                (b[2] == 0x00 && b[3] == 0x01 && b[4] == 0x00 && b[5] == 0x00 &&
                    b[6] == 0x00 && b[7] == 0x00 && b[8] == 0x00 && b[9] == 0x00 &&
                    b[10] == 0x00 && b[11] == 0x00 && b[12] == 0x00 && b[13] == 0x00 &&
                    b[14] == 0x00 && b[15] in 1..3) ||
                // AMT: 2001:3::/32.
                (b[2] == 0x00 && b[3] == 0x03) ||
                // AS112-v6: 2001:4:112::/48.
                (b[2] == 0x00 && b[3] == 0x04 && b[4] == 0x01 && b[5] == 0x12) ||
                // ORCHIDv2 and Drone Remote ID DETs are marked globally reachable by IANA.
                (b[2] == 0x00 && ((b[3] and 0xf0) == 0x20 || (b[3] and 0xf0) == 0x30))
            if (!globalException) return false
        }
        // Documentation: 2001:db8::/32.
        if (b[2] == 0x0d && b[3] == 0xb8) return false
    }
    // Deprecated 6to4 transition space and documentation prefix.
    if (b[0] == 0x20 && b[1] == 0x02) return false // 2002::/16
    if (b[0] == 0x3f && b[1] == 0xff && (b[2] and 0xf0) == 0x00) return false // 3fff::/20
    // Segment Routing SIDs are not globally reachable according to IANA.
    if (b[0] == 0x5f && b[1] == 0x00) return false // 5f00::/16
    return true
}

internal fun isDeviceLimitNotice(value: String): Boolean {
    val normalized = value.lowercase().replace('ё', 'е')
    return listOf(
        "максимальн" to "устройств",
        "лимит" to "устройств",
        "maximum" to "device",
        "max devices" to "",
        "device limit" to "",
        "too many devices" to ""
    ).any { (first, second) ->
        normalized.contains(first) && (second.isEmpty() || normalized.contains(second))
    }
}

data class SubscriptionFetchResult(
    val payload: String,
    val uploadBytes: Long?,
    val downloadBytes: Long?,
    val totalBytes: Long?,
    val expiresAtEpochSeconds: Long?,
    val title: String?,
    val description: String?,
    val supportUrl: String?,
    val webPageUrl: String?,
    val renewUrl: String?,
    val updateIntervalHours: Long?,
    val subExpireEnabled: Boolean? = null,
    val subExpireButtonLink: String? = null,
    val subInfoText: String? = null,
    val subInfoColor: String? = null,
    val subInfoButtonText: String? = null,
    val subInfoButtonLink: String? = null,
    val deviceLimitMessage: String? = null,
    val httpStatusCode: Int = 200,
    val contentType: String? = null,
    val responseBytes: Int = payload.toByteArray(Charsets.UTF_8).size,
    val responseFormat: String = "unknown",
    val detectedUriCount: Int = 0,
    val detectedUriSchemes: Map<String, Int> = emptyMap(),
    val fetchedAtEpochMillis: Long = System.currentTimeMillis(),
    val effectiveUrl: String? = null,
    val providerSortMode: Int? = null,
    val announceUrl: String? = null,
    val supportEmail: String? = null
) {
    val usedBytes: Long? get() = if (uploadBytes != null && downloadBytes != null) uploadBytes + downloadBytes else null
}

/** Status is available to native format negotiation without inspecting provider text or retrying denial. */
internal class SubscriptionHttpException(
    val statusCode: Int,
    message: String,
    val deviceRestricted: Boolean = false
) : IllegalStateException(message) {
    val isOptionalFormatUnavailable: Boolean
        get() = !deviceRestricted && (statusCode == 404 || statusCode == 406)
}

/** HTTPS-only subscription downloader. Reads standard subscription-userinfo metadata when supplied. */
class VlessSubscriptionClient internal constructor(private val binding: SubscriptionHttpBinding? = null) {
    private companion object {
        const val MAX_SUBSCRIPTION_BYTES = 10 * 1024 * 1024
    }

    private fun sameHttpsOrigin(first: HttpUrl, second: HttpUrl): Boolean =
        first.scheme == "https" && second.scheme == "https" &&
            first.host.equals(second.host, ignoreCase = true) && first.port == second.port

    private val httpClient: OkHttpClient by lazy {
        val route = checkNotNull(binding) { "Не выбрана сеть подписки" }
        OkHttpClient.Builder()
            // Pin DNS and socket to the SAME captured Android Network. No
            // ProxySelector/default resolver or physical fallback on route loss.
            .dns(PublicOnlySubscriptionDns { host ->
                route.requireCurrent()
                route.resolve(host).also { route.requireCurrent() }
            })
            .socketFactory(route.socketFactory)
            .proxy(java.net.Proxy.NO_PROXY)
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .followRedirects(false)
            .followSslRedirects(false)
            .build()
    }

    fun download(address: String): String = downloadWithMetadata(address).payload

    fun downloadWithMetadata(address: String, requestHeaders: Map<String, String> = emptyMap()): SubscriptionFetchResult {
        val route = checkNotNull(binding) { "Не выбрана сеть подписки" }
        route.requireCurrent()
        var current = runCatching { address.toHttpUrl() }.getOrElse {
            throw IllegalArgumentException("Некорректный адрес подписки")
        }
        require(current.scheme == "https" && current.host.isNotBlank() &&
            current.username.isEmpty() && current.password.isEmpty()) {
            "Разрешены только HTTPS-адреса без встроенных учётных данных"
        }
        var activeRequestHeaders = requestHeaders
        // Four redirects require a fifth request for the final destination.
        repeat(5) {
            require(current.scheme == "https") { "Разрешены только HTTPS-переадресации" }
            // IP literals can bypass OkHttp's custom DNS, including on redirects.
            val host = current.host
            if (':' in host || host.all { it in '0'..'9' || it == '.' }) {
                require(isPublicInternetAddress(InetAddress.getByName(host))) {
                    "Недопустимый IP-адрес источника подписки"
                }
            }
            val requestBuilder = Request.Builder()
                .url(current)
                .get()
                .header("User-Agent", "Vento/${BuildConfig.VERSION_NAME}")
                .header("Accept", "*/*")
            activeRequestHeaders.forEach { (name, value) ->
                if (name.matches(Regex("[A-Za-z0-9-]{1,64}")) &&
                    !name.equals("Host", true) &&
                    !name.equals("Content-Length", true) &&
                    value.isNotBlank() && value.length <= 512) {
                    requestBuilder.header(name, value)
                }
            }
            route.requireCurrent()
            val call = httpClient.newCall(requestBuilder.build())
            route.observe(call::cancel).use {
                route.requireCurrent()
                call.execute().use { response ->
                    route.requireCurrent()
                    val code = response.code
                    if (code in 300..399) {
                        val location = response.header("Location") ?: error("Переадресация без адреса")
                        val redirected = current.resolve(location) ?: error("Некорректный адрес переадресации")
                        require(redirected.scheme == "https" && redirected.username.isEmpty() &&
                            redirected.password.isEmpty()) {
                            "Небезопасная HTTPS-переадресация запрещена"
                        }
                        activeRequestHeaders = safeHeadersAfterRedirect(
                            activeRequestHeaders,
                            sameHttpsOrigin(current, redirected)
                        )
                        current = redirected
                    } else {
                        val body = response.body
                        // Standard device-limit headers can accompany a 200 notice or
                        // a 404 response. Treat them as denial; don't try another format.
                        fun flag(name: String) = response.header(name)?.trim()?.equals("true", true) == true
                        if (flag("x-hwid-max-devices-reached") || flag("x-hwid-limit")) {
                            throw SubscriptionHttpException(code,
                                "Достигнут максимальный лимит устройств у провайдера. Список не изменён.", true)
                        }
                        if (flag("x-hwid-not-supported")) {
                            throw SubscriptionHttpException(code,
                                "Провайдер требует ID устройства. Проверьте отправку данных устройства в Vento.", true)
                        }
                        if (code !in 200..299) {
                            val errorBody = runCatching {
                                response.peekBody(1200L).string()
                            }.getOrDefault("")
                            val providerNotice = firstHeader(response.headers, "announce", "sub-info-text", "device-limit-message", "x-device-limit-message")
                            val bodyMetadata = extractPayloadMetadata(errorBody)
                            val bodyNotice = bodyMetadata["device-limit-message"]
                                ?: bodyMetadata["announce"]
                                ?: bodyMetadata["sub-info-text"]
                            val plainError = errorBody.trim().takeIf {
                                it.isNotBlank() && it.length <= 500 &&
                                    !it.startsWith("<!doctype", true) && !it.startsWith("<html", true)
                            }
                            val notice = providerNotice ?: bodyNotice ?: plainError
                            val deviceLimit = notice?.let(::isDeviceLimitNotice) == true || isDeviceLimitNotice(errorBody)
                            throw SubscriptionHttpException(
                                code,
                                when {
                                    deviceLimit -> "Достигнут максимальный лимит устройств у провайдера. Удалите лишнее устройство в личном кабинете и повторите импорт."
                                    !notice.isNullOrBlank() -> notice
                                    else -> "Сервер подписки ответил HTTP $code"
                                },
                                deviceRestricted = deviceLimit
                            )
                        }
                        val bytes = body?.byteStream()?.use { readBounded(it, MAX_SUBSCRIPTION_BYTES) }
                            ?: ByteArray(0)
                        val payload = String(bytes, Charsets.UTF_8)
                        val result = metadataFromPayload(payload, response.headers, bytes.size).copy(
                            httpStatusCode = code,
                            contentType = normalizeContentType(body?.contentType()?.toString()),
                            effectiveUrl = current.toString()
                        )
                        route.requireCurrent()
                        return result
                    }
                }
            }
        }
        error("Слишком много переадресаций подписки")
    }

    /** Decode explicit provider metadata identically for remote and local sources.
     * This is a pure parse: local imports do not issue a request or enable refresh.
     */
    internal fun metadataFromPayload(
        payload: String,
        headers: Headers = Headers.Builder().build(),
        responseBytes: Int = payload.toByteArray(Charsets.UTF_8).size
    ): SubscriptionFetchResult {
        val metadata = extractPayloadMetadata(payload)
        val display = providerDisplayMetadata(headers, metadata)
        val info = parseUserInfo(headers["subscription-userinfo"] ?: metadata["subscription-userinfo"])
        val schemes = countShareUriSchemes(payload)
        return SubscriptionFetchResult(
            payload = payload,
            uploadBytes = info["upload"],
            downloadBytes = info["download"],
            totalBytes = info["total"],
            expiresAtEpochSeconds = info["expire"],
            title = display.title,
            description = display.description,
            announceUrl = display.announceUrl,
            supportEmail = safeProviderSupportEmail(preferredProviderDirective(headers, metadata, "support-email")),
            supportUrl = safeWebUrl(firstHeader(headers, "support-url") ?: metadata["support-url"]),
            webPageUrl = safeWebUrl(firstHeader(headers, "profile-web-page-url", "web-page-url", "homepage") ?: metadata["profile-web-page-url"] ?: metadata["homepage"]),
            renewUrl = safeWebUrl(firstHeader(headers, "renew-url", "payment-url", "subscription-renew-url", "subscription-payment-url")
                ?: metadata["renew-url"] ?: metadata["payment-url"] ?: metadata["sub-expire-button-link"]),
            updateIntervalHours = parseUpdateInterval(firstHeader(headers, "profile-update-interval", "x-profile-update-interval")
                ?: metadata["profile-update-interval"]),
            subExpireEnabled = parseEnabled(firstHeader(headers, "sub-expire") ?: metadata["sub-expire"]),
            subExpireButtonLink = safeWebUrl(firstHeader(headers, "sub-expire-button-link") ?: metadata["sub-expire-button-link"]),
            subInfoText = firstHeader(headers, "sub-info-text")?.let { cleanMetadataValue(it, multiline = true) } ?: metadata["sub-info-text"],
            subInfoColor = (firstHeader(headers, "sub-info-color") ?: metadata["sub-info-color"])
                ?.lowercase()?.takeIf { it in setOf("red", "blue", "green") },
            subInfoButtonText = (firstHeader(headers, "sub-info-button-text")?.let { cleanMetadataValue(it) } ?: metadata["sub-info-button-text"])?.take(25),
            subInfoButtonLink = safeWebUrl(firstHeader(headers, "sub-info-button-link") ?: metadata["sub-info-button-link"]),
            deviceLimitMessage = firstHeader(headers, "device-limit-message", "device-limit", "hwid-message")
                ?: metadata["device-limit-message"] ?: metadata["device-limit"],
            responseBytes = responseBytes,
            responseFormat = classifyResponseFormat(payload),
            detectedUriCount = schemes.values.sum(),
            detectedUriSchemes = schemes,
            providerSortMode = providerSortMode(preferredProviderDirective(headers, metadata, "sort-order", "subscriptions-sort-type"))
        )
    }

    private fun readBounded(input: java.io.InputStream, limit: Int): ByteArray {
        val output = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            total += count
            require(total <= limit) { "Файл подписки больше 10 МБ" }
            output.write(buffer, 0, count)
        }
        return output.toByteArray()
    }

    private fun firstHeader(headers: Headers, vararg names: String): String? =
        names.asSequence().mapNotNull { headers[it] }.map { it.trim() }
            .firstOrNull { it.isNotBlank() && it.length <= 2048 }


    /** An explicit provider header, even empty or invalid, supersedes an inline
     * recommendation/contact. Never revive stale inline data when the provider
     * has withdrawn a directive in its current response. Keep aliases ordered. */
    private fun preferredProviderDirective(headers: Headers, metadata: Map<String, String>, vararg names: String): String? {
        for (name in names) {
            val raw = headers[name] ?: continue
            return raw.trim().takeIf { it.length <= 2048 }
        }
        return names.firstNotNullOfOrNull { metadata[it] }
    }

    /** Keep server-controlled Content-Type values out of persistent diagnostics. */
    private fun normalizeContentType(raw: String?): String? {
        val mime = raw?.substringBefore(';')?.trim()?.lowercase(java.util.Locale.ROOT)
            ?.takeIf { it.isNotBlank() } ?: return null
        return when (mime) {
            "text/plain", "text/html", "application/json", "text/json",
            "application/yaml", "text/yaml", "application/x-yaml", "text/x-yaml",
            "application/octet-stream" -> mime
            else -> "other"
        }
    }

    private fun classifyResponseFormat(payload: String): String {
        val value = payload.trim().removePrefix("\uFEFF").trimStart()
        return when {
            value.isEmpty() -> "empty"
            value.startsWith("{") || value.startsWith("[") -> "json"
            value.startsWith("[Interface]", true) -> "wireguard_ini"
            value.startsWith("proxies:") || value.startsWith("proxy-providers:") -> "clash_yaml"
            value.contains("://") -> "uri_list"
            value.matches(Regex("[A-Za-z0-9+/=_\\-\\s]+")) -> "base64_or_encoded"
            else -> "text_or_unknown"
        }
    }

    /**
     * Count every URI scheme, not only protocols Vento currently imports.
     * This makes unsupported provider nodes visible in diagnostics without
     * logging credentials, hosts, paths, or complete share links.
     */
    private fun countShareUriSchemes(payload: String): Map<String, Int> {
        val direct = VpnSubscriptionParser.countUriSchemes(payload)
        if (direct.isNotEmpty()) return direct
        val compact = payload.filterNot(Char::isWhitespace)
        if (compact.isEmpty() || compact.length > MAX_SUBSCRIPTION_BYTES) return emptyMap()
        val decoded = runCatching {
            val normalized = compact.replace('-', '+').replace('_', '/').trimEnd('=')
            val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
            String(java.util.Base64.getDecoder().decode(padded), Charsets.UTF_8)
        }.getOrNull() ?: return emptyMap()
        return VpnSubscriptionParser.countUriSchemes(decoded)
    }

    internal data class ProviderDisplayMetadata(val title: String?, val description: String?, val announceUrl: String?)

    /** Split the provider title envelope once; never treat its description as a server name. */
    internal fun providerDisplayMetadata(headers: Headers, metadata: Map<String, String>): ProviderDisplayMetadata {
        fun splitTitle(value: String?): Pair<String, String?>? {
            val lines = value?.lineSequence()?.toList() ?: return null
            val name = lines.firstOrNull()?.trim()?.takeIf {
                it.isNotBlank() && !it.contains("://") && !it.startsWith("base64:", true) &&
                    it.none { ch -> ch.isISOControl() || ch in '\u202A'..'\u202E' || ch in '\u2066'..'\u2069' }
            } ?: return null
            return name to lines.drop(1).joinToString("\n").trim().takeIf(String::isNotBlank)
        }
        val title = splitTitle(firstHeader(headers, "profile-title", "subscription-name", "x-subscription-name")
            ?.let { cleanMetadataValue(it, multiline = true) }) ?: splitTitle(
            metadata["profile-title"] ?: metadata["profile-name"] ?: metadata["subscription-name"])
        val description = firstHeader(headers, "profile-description", "subscription-description", "announce", "x-subscription-description")
            ?.let { cleanMetadataValue(it, multiline = true) }
            ?: metadata["announce"] ?: metadata["profile-description"] ?: metadata["subscription-description"]
            ?: title?.second
        return ProviderDisplayMetadata(
            title?.first ?: contentDispositionName(firstHeader(headers, "content-disposition")),
            description,
            safeWebUrl(firstHeader(headers, "announce-url") ?: metadata["announce-url"])
        )
    }

    private fun cleanMetadataValue(raw: String, multiline: Boolean = false): String? {
        val value = raw.trim().removePrefix("\uFEFF").trim()
        if (value.isBlank() || value.length > 8192) return null
        val decoded = if (value.startsWith("base64:", true)) {
            val encoded = value.substringAfter(':').trim().replace('-', '+').replace('_', '/')
            runCatching {
                val padded = encoded + "=".repeat((4 - encoded.length % 4) % 4)
                String(java.util.Base64.getDecoder().decode(padded), Charsets.UTF_8)
            }.getOrNull() ?: return null
        } else value
        val clean = if (multiline) decoded.replace("\\r\\n", "\n").replace("\\n", "\n")
            .replace("\r\n", "\n").replace('\r', '\n').trim() else decoded.trim()
        if (!multiline && (clean.startsWith("http://") || clean.startsWith("https://"))) return null
        if (listOf("vless://", "vmess://", "trojan://", "ss://", "hysteria2://").any { clean.startsWith(it, true) }) return null
        return clean.takeIf { it.isNotBlank() && it.length <= 2048 && !it.contains('\uFFFD') &&
            it.none { ch -> ch.isISOControl() && !(multiline && (ch == '\n' || ch == '\t')) } }
    }

    /** Read explicit metadata directives from all supported envelopes, not just ten lines. */
    internal fun extractPayloadMetadata(payload: String): Map<String, String> {
        val candidates = ArrayList<String>()
        candidates += payload
        val compact = payload.trim()
        if (compact.isNotEmpty() && compact.length <= MAX_SUBSCRIPTION_BYTES && compact.length % 4 == 0) {
            runCatching { candidates += String(java.util.Base64.getMimeDecoder().decode(compact), Charsets.UTF_8) }
        }
        val allowed = setOf(
            "profile-title", "profile-name", "subscription-name", "announce",
            "profile-description", "subscription-description", "support-url", "support-email", "announce-url",
            "profile-web-page-url", "homepage", "subscription-userinfo", "profile-update-interval",
            "renew-url", "payment-url", "sub-expire", "sub-expire-button-link",
            "sub-info-text", "sub-info-color", "sub-info-button-text", "sub-info-button-link",
            "device-limit", "device-limit-message", "subscriptions-sort-type", "sort-order"
        )
        val result = linkedMapOf<String, String>()
        fun clean(key: String, rawValue: String): String? =
            if (key == "support-email") {
                safeProviderSupportEmail(rawValue)
            } else if (key.endsWith("-url") || key.endsWith("-link") || key == "homepage") {
                safeWebUrl(rawValue)
            } else cleanMetadataValue(rawValue, multiline = key in setOf("profile-title", "profile-name", "subscription-name", "announce", "profile-description", "subscription-description", "sub-info-text"))
        val authoritative = VpnSubscriptionParser.subscriptionMetadata(payload)
        authoritative.forEach { (key, rawValue) ->
            if (key in allowed) clean(key, rawValue)?.let { result[key] = it }
        }
        // Fallback syntax must not revive another alias (or an invalid
        // value) explicitly withdrawn by the structured envelope parser.
        val claimed = authoritative.keys.flatMap(VpnSubscriptionParser::providerMetadataFamily).toSet()
        for (candidate in candidates) {
            for (line in candidate.lineSequence().take(128)) {
                val trimmed = line.trim().removePrefix("\\uFEFF")
                val comment = trimmed.removePrefix("#").removePrefix(";").removePrefix("//").trim()
                val separator = comment.indexOfAny(charArrayOf('=', ':'))
                if (separator <= 0) continue
                val key = comment.substring(0, separator).trim().lowercase()
                if (key !in allowed || key in result || key in claimed) continue
                val rawValue = comment.substring(separator + 1).trim()
                val value = clean(key, rawValue)
                if (value != null) result[key] = value
            }
        }
        return result
    }

    private fun parseEnabled(raw: String?): Boolean? = when (raw?.trim()?.lowercase()) {
        "1", "true", "yes", "on" -> true
        "0", "false", "no", "off" -> false
        else -> null
    }

    private fun extractPayloadUpdateInterval(payload: String): String? = extractPayloadMetadata(payload)["profile-update-interval"]

    /** RFC 6266 filename fallback, without interpreting a literal plus as a space
     * or removing a version/domain suffix that is part of the provider's name. */
    private fun contentDispositionName(raw: String?): String? {
        if (raw.isNullOrBlank() || raw.length > 8192) return null
        fun displayName(value: String?): String? {
            val basename = value?.trim()?.substringAfterLast('/')?.substringAfterLast('\\') ?: return null
            val name = basename.replace(Regex("""\.(?:txt|yaml|yml|json|conf)$""", RegexOption.IGNORE_CASE), "").trim()
            return name.takeIf {
                it.isNotBlank() && it.length <= 80 && it != "." && it != ".." &&
                    !it.contains('\uFFFD') && !it.contains("://") &&
                    it.none { ch -> ch.isISOControl() || ch in '\u202A'..'\u202E' || ch in '\u2066'..'\u2069' }
            }
        }
        val extended = Regex("""(?:^|;)\s*filename\*\s*=\s*UTF-8'[^']*'([^;]+)""", RegexOption.IGNORE_CASE)
            .find(raw)?.groupValues?.getOrNull(1)?.trim()
        val decoded = extended?.let {
            runCatching { java.net.URLDecoder.decode(it.replace("+", "%2B"), "UTF-8") }.getOrNull()
        }
        displayName(decoded)?.let { return it }
        val plain = Regex("""(?:^|;)\s*filename\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^;]*))""", RegexOption.IGNORE_CASE)
            .find(raw) ?: return null
        val literal = plain.groups[1]?.value?.replace(Regex("""\\(.)"""), "$1") ?: plain.groups[2]?.value
        return displayName(literal)
    }

    internal fun safeWebUrl(raw: String?): String? {
        val value = raw?.trim()?.takeIf { it.length in 1..2048 } ?: return null
        if (value.any { it.isISOControl() || it.isWhitespace() || Character.getType(it) == Character.FORMAT.toInt() || it == '\\' }) return null
        val uri = runCatching { java.net.URI(value) }.getOrNull() ?: return null
        if (uri.scheme?.lowercase() !in setOf("https", "http") || uri.host.isNullOrBlank() ||
            uri.rawUserInfo != null || uri.isOpaque || (uri.port != -1 && uri.port !in 1..65535)) return null
        return value
    }

    private fun parseUpdateInterval(raw: String?): Long? =
        raw?.trim()?.toLongOrNull()?.takeIf { it in 1L..720L }

    internal fun parseUserInfo(header: String?): Map<String, Long> {
        if (header.isNullOrBlank()) return emptyMap()
        val values = mutableMapOf<String, Long>()
        var expiry: Long? = null
        var expirySeen = false
        var expiryInvalid = false
        for (item in header.split(';')) {
            val parts = item.trim().split('=', limit = 2)
            if (parts.size != 2) continue
            val key = parts[0].trim().lowercase()
            val n = parts[1].trim().toLongOrNull()?.takeIf { it >= 0L }
            if (key == "expire") {
                val seconds = n?.let { if (it > 32_000_000_000L) it / 1000L else it }
                // Provider metadata must not invent an expiry or a notification.
                if (seconds == null || seconds > 253_402_300_799L ||
                    (expirySeen && seconds != expiry)) expiryInvalid = true
                expirySeen = true
                expiry = seconds
            } else if (key in setOf("upload", "download", "total") && n != null) {
                values[key] = n
            }
        }
        if (!expiryInvalid) expiry?.let { values["expire"] = it }
        return values
    }
}


/** Device-identifying headers must never cross an HTTPS origin redirect. */
internal fun safeHeadersAfterRedirect(
    headers: Map<String, String>,
    sameOrigin: Boolean
): Map<String, String> = if (sameOrigin) headers else headers.filterKeys {
    it.equals("User-Agent", ignoreCase = true) || it.equals("Accept", ignoreCase = true)
}

/** Provider contact is inert display/copy data, never a URL or mail command. */
internal fun safeProviderSupportEmail(raw: String?): String? {
    val value = raw?.trim(' ')?.takeIf { it.length in 3..254 } ?: return null
    if (value.any { it.code !in 33..126 } || value.count { it == '@' } != 1) return null
    val local = value.substringBefore('@')
    val domain = value.substringAfter('@')
    if (local.length !in 1..64 || local.startsWith('.') || local.endsWith('.') || ".." in local) return null
    if (local.any { it !in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.!#$%&'*+-/=?^_`{|}~" }) return null
    val labels = domain.split('.')
    if (labels.size < 2 || labels.any { label ->
            label.length !in 1..63 || label.startsWith('-') || label.endsWith('-') ||
                label.any { it !in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-" }
        }) return null
    return value
}
