package com.vento.vpn.platform

import android.content.Context
import android.os.Build
import com.vento.vpn.BuildConfig
import com.vento.vpn.core.profile.SubscriptionFetchResult
import com.vento.vpn.core.profile.isDeviceLimitNotice
import com.vento.vpn.core.profile.isGenericProxyLabel
import com.vento.vpn.core.profile.subscriptionListPresentation
import com.vento.vpn.core.profile.isHeader
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.profile.SubscriptionImportPipeline
import com.vento.vpn.core.profile.VlessSubscriptionClient
import com.vento.vpn.core.profile.VpnSubscriptionParser
import java.util.Locale
import java.util.UUID

/**
 * Vento subscription request identity.
 *
 * Keep one stable random UUIDv4 per app installation for providers that
 * support device identification. It is not derived from hardware identifiers.
 */
object SubscriptionRequestIdentity {
    private const val PREFS = "vento_subscription_identity"
    private const val KEY_HWID = "hwid"
    private const val INCY_COMPAT_VERSION = "4.0.8"

    data class UserAgentOption(val label: String, val value: String)

    fun userAgentOptions(): List<UserAgentOption> = listOf(
        UserAgentOption("Только Vento", "Vento-android/${BuildConfig.VERSION_NAME}"),
        UserAgentOption("v2rayNG", "v2rayNG/1.10.0"),
        UserAgentOption("Happ (совместимость)", "Happ/4.13.0"),
        UserAgentOption("INCY (совместимость)", "INCY/$INCY_COMPAT_VERSION/android"),
        UserAgentOption("Hiddify", "Hiddify/2.5.7"),
        UserAgentOption("Karing", "Karing/1.1"),
        UserAgentOption("Streisand", "Streisand"),
        UserAgentOption("sing-box", "sing-box/1.12.0"),
        UserAgentOption("Mihomo / Clash", "mihomo/1.19.35")
    )

    fun userAgent(context: Context): String {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val selected = prefs.getString("user_agent", null)
        val options = userAgentOptions()
        // Preserve the user's INCY compatibility choice across the UA format/version update.
        val migratedSelection = if (selected == "INCY/3.3.1") {
            options.first { it.label.startsWith("INCY") }.value
        } else selected
        return options.firstOrNull { it.value == migratedSelection }?.value
            ?: options.first().value
    }

    fun userAgentLabel(context: Context): String {
        val value = userAgent(context)
        return userAgentOptions().firstOrNull { it.value == value }?.label ?: "Vento"
    }

    fun setUserAgent(context: Context, value: String) {
        val allowed = userAgentOptions().any { it.value == value }
        require(allowed) { "Неизвестный User-Agent" }
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString("user_agent", value).apply()
    }

    @Synchronized
    fun headers(context: Context, selectedAgent: String = userAgent(context)): Map<String, String> {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val hwid = prefs.getString(KEY_HWID, null)
            ?.takeIf { runCatching { UUID.fromString(it).toString() == it }.getOrDefault(false) }
            ?: UUID.randomUUID().toString().lowercase().also {
                prefs.edit().putString(KEY_HWID, it).apply()
            }
        val result = linkedMapOf("User-Agent" to selectedAgent)
        // Device metadata is opt-out and uses only a random install UUID plus
        // non-unique Android model/version fields. Locale is device metadata too.
        val sendDeviceMetadata = prefs.getBoolean("send_hwid", true)
        if (sendDeviceMetadata) {
            result["x-hwid"] = hwid
            result["x-device-os"] = "android"
            result["x-ver-os"] = Build.VERSION.RELEASE.orEmpty().take(100)
            result["x-device-model"] = Build.MODEL.orEmpty().take(100)
            if (selectedAgent.startsWith("INCY/", ignoreCase = true)) {
                // INCY documents X-Device-ID as an Android alias for x-hwid.
                result["X-Device-ID"] = hwid
            }
        }
        if (selectedAgent.startsWith("INCY/", ignoreCase = true)) {
            result["x-app-version"] = INCY_COMPAT_VERSION
            result["x-client"] = "INCY"
            // Locale is device metadata too; honor the same opt-out as HWID/model headers.
            if (sendDeviceMetadata) {
                val locale = Locale.getDefault().toLanguageTag().take(35)
                result["Accept-Language"] = locale
                result["x-device-locale"] = locale
            }
        }
        return result
    }

    private const val AUTO = "@auto"
    internal const val COMPARE = "@compare"
    private val ENGINE = "sing-box/1.14.7 Vento-android/${BuildConfig.VERSION_NAME}"

    fun sourceOptions() = listOf(
        UserAgentOption("Авто · Vento и sing-box", AUTO),
        UserAgentOption("Сравнить также Happ и INCY", COMPARE)
    ) + userAgentOptions()

    fun sourceMode(context: Context, url: String): String {
        val prefs = context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
        val mode = prefs.getString("client_mode_${SubscriptionKey.stable(url)}", null)
        if (mode == "@vento") return userAgentOptions().first().value
        if (mode != null && sourceOptions().any { it.value == mode }) return mode
        val legacy = userAgent(context)
        return if (legacy == userAgentOptions().first().value) AUTO else legacy
    }

    internal fun storedMode(mode: String): String =
        if (mode == userAgentOptions().first().value) "@vento" else mode

    internal class SmallerSubscriptionException(previous: Int, received: Int) :
        IllegalStateException("Получено $received вместо $previous. Сохранены прежний формат и список серверов.")

    internal fun checkReplacement(
        previousSize: Int, previousWinner: String?, changingMode: Boolean, result: Download
    ) {
        val count = result.parsed.entries.size
        if (count < previousSize && (changingMode || previousWinner != result.winner)) {
            throw SmallerSubscriptionException(previousSize, count)
        }
    }

    internal fun candidates(mode: String): List<UserAgentOption> {
        val options = userAgentOptions()
        val native = UserAgentOption("Vento", options.first().value)
        val engine = UserAgentOption("sing-box", ENGINE)
        return when (mode) {
            AUTO -> listOf(native, engine)
            COMPARE -> listOf(native, engine) + options.filter {
                it.value.startsWith("Happ/") || it.value.startsWith("INCY/")
            }
            else -> listOf(options.first { it.value == mode })
        }
    }

    /** On an ordinary refresh, retry the previously successful, known format first.
     * An explicit user mode change must never silently use the old format.
     */
    internal fun refreshCandidates(mode: String, previousWinner: String?, explicitMode: Boolean): List<UserAgentOption> {
        val options = candidates(mode)
        if (explicitMode || previousWinner == null) return options
        val cached = options.firstOrNull { it.value == previousWinner }
            ?: if (mode == AUTO) userAgentOptions().firstOrNull { it.value == previousWinner } else null
        return if (cached == null) options else listOf(cached) + options.filterNot { it.value == cached.value }
    }

    data class Download(
        val fetched: SubscriptionFetchResult,
        val parsed: VpnSubscriptionParser.ParsedSubscription,
        val winner: String,
        val counts: String
    )

    private fun isPreferred(candidate: VpnSubscriptionParser.ParsedSubscription, current: VpnSubscriptionParser.ParsedSubscription): Boolean {
        val candidateIds = candidate.entries.mapTo(hashSetOf()) { it.second.identity }
        val currentIds = current.entries.mapTo(hashSetOf()) { it.second.identity }
        fun docCount(parsed: VpnSubscriptionParser.ParsedSubscription) =
            parsed.groups.count { it.type.startsWith("xray-config:") || it.type.startsWith("xray-balancer:") }
        // When the physical coverage is equal, prefer actual named JSON document
        // boundaries instead of exposing the same candidates as a flat list.
        if (candidateIds == currentIds && docCount(candidate) != docCount(current)) {
            return docCount(candidate) > docCount(current)
        }
        if (candidate.entries.size != current.entries.size) return candidate.entries.size > current.entries.size
        // At equal node counts, keep the format with usable provider groups.
        fun coverage(parsed: VpnSubscriptionParser.ParsedSubscription): Int {
            val ids = parsed.entries.mapTo(hashSetOf()) { it.second.identity }
            return parsed.groups.flatMap { it.memberTags }.filter { it in ids }.toSet().size
        }
        val a = coverage(candidate)
        val b = coverage(current)
        if (a != b) return a > b
        if (candidate.groups.size != current.groups.size) return candidate.groups.size > current.groups.size
        // Prefer useful provider labels over generic proxy tags on otherwise equal lists.
        fun named(parsed: VpnSubscriptionParser.ParsedSubscription) = parsed.entries.count { (_, profile) ->
            profile.name != profile.server && !isGenericProxyLabel(profile.name)
        }
        return named(candidate) > named(current)
    }

    /** Compare complete responses, never mix credentials, groups or routing from different formats. */
    internal fun choose(
        formats: List<UserAgentOption>,
        previousSize: Int,
        fetch: (UserAgentOption) -> SubscriptionFetchResult,
        parse: (SubscriptionFetchResult, UserAgentOption) -> VpnSubscriptionParser.ParsedSubscription,
        reuseFirst: Boolean = false
    ): Download {
        val results = mutableListOf<String>()
        var best: Download? = null
        var firstFailure: Exception? = null
        for (format in formats) {
            val label = format.label.substringBefore(" (").removePrefix("Только ")
            val response = try {
                fetch(format)
            } catch (error: Exception) {
                // Do not retry a transport error, denial or rate limit with other identities.
                if (best == null) throw error
                results += "$label — ошибка"
                firstFailure = firstFailure ?: error
                break
            }
            // Some providers publish a numeric device quota even on successful downloads.
            val notice = response.deviceLimitMessage?.trim().orEmpty()
            if (isDeviceLimitNotice(notice) || notice.equals("true", true)) {
                val limit = IllegalStateException("Достигнут лимит устройств у провайдера. Список не изменён.")
                if (best == null) throw limit
                results += "$label — ограничение"
                firstFailure = limit
                break
            }
            val parsed = try {
                parse(response, format).also { require(it.entries.isNotEmpty()) { "Нет доступных серверов" } }
            } catch (error: Exception) {
                firstFailure = firstFailure ?: error
                results += "$label — не разобран"
                continue
            }
            val count = parsed.entries.size
            results += "$label: $count"
            val current = best
            if (current == null || isPreferred(parsed, current.parsed)) {
                best = Download(response, parsed, format.value, "")
            }
            if (reuseFirst && firstFailure == null && count >= previousSize) break
        }
        val selected = best ?: throw (firstFailure ?: IllegalArgumentException("Подписка пуста"))
        if (firstFailure != null && selected.parsed.entries.size < previousSize) {
            error("Не все форматы загрузились. Сохранён прежний список ($previousSize серверов).")
        }
        val stats = selected.parsed.linkStats
        if (stats != null && (stats.rejected > 0 || stats.duplicates > 0)) {
            results += "отклонено: ${stats.rejected}, повторов: ${stats.duplicates}"
        }
        return selected.copy(counts = results.joinToString(" · "))
    }

    fun load(context: Context, url: String, background: Boolean = false, requestedMode: String? = null): Download {
        val prefs = context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
        val key = SubscriptionKey.key(prefs, url)
        val currentMode = sourceMode(context, url)
        val winner = prefs.getString("client_winner_$key", null)
        val options = refreshCandidates(requestedMode ?: currentMode, winner, requestedMode != null)
        val cached = options.firstOrNull { it.value == winner }
        // A shorter cached response can indicate a provider falling back to plain URI mode.
        val reuse = background && cached != null
        val formats = if (reuse) options.sortedBy { it != cached } else options
        val client = VlessSubscriptionClient()
        val previous = prefs.getStringSet("profiles_$key", emptySet()).orEmpty().size
        return choose(formats, previous, { option ->
            client.downloadWithMetadata(url, headers(context, option.value))
        }, { response, option ->
            SubscriptionImportPipeline.parseDetailed(response.payload, response.effectiveUrl ?: url, headers(context, option.value))
        }, reuseFirst = reuse).also { result ->
            val parsed = result.parsed
            val presentation = subscriptionListPresentation(parsed.entries.map { it.second }, parsed.groups, true)
            DiagnosticsStore(context).add("SUBSCRIPTION_FORMAT build=${BuildConfig.CI_RUN_NUMBER} format=${result.fetched.responseFormat} physical=${parsed.entries.size} logical=${presentation.rootProfiles.size + presentation.groups.size} groups=${parsed.groups.size} xray_docs=${parsed.groups.count { it.type.startsWith("xray") }} headers=${parsed.groups.count { it.isHeader() }} formats=${result.counts}")
            checkReplacement(previous, winner, requestedMode != null && requestedMode != currentMode, result)
        }
    }
}
