package com.vento.vpn.platform

import android.content.Context
import android.os.Build
import com.vento.vpn.BuildConfig
import com.vento.vpn.core.profile.SubscriptionFetchResult
import com.vento.vpn.core.profile.isDeviceLimitNotice
import com.vento.vpn.core.profile.isGenericProxyLabel
import com.vento.vpn.core.profile.subscriptionListPresentation
import com.vento.vpn.core.profile.logicalSubscriptionRows
import com.vento.vpn.core.profile.encodeProviderOrder
import com.vento.vpn.core.profile.decodeSubscriptionProfileNames
import com.vento.vpn.core.profile.globalAutoScope
import com.vento.vpn.core.profile.isHeader
import com.vento.vpn.core.profile.isAutomatic
import com.vento.vpn.core.profile.isUnavailable
import com.vento.vpn.core.profile.SingBoxConfigImporter
import com.vento.vpn.core.profile.SubscriptionServerRow
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.profile.SubscriptionImportPipeline
import com.vento.vpn.core.profile.VlessSubscriptionClient
import com.vento.vpn.core.profile.VpnSubscriptionParser
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import com.vento.vpn.core.profile.SubscriptionHttpException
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
    private const val AUTO = "@auto"
    internal const val COMPARE = AUTO
    private const val NATIVE = "@vento"
    private const val XRAY = "@json"
    private const val SINGBOX = "@singbox"
    private const val MIHOMO = "@mihomo"

    /** The actual app identity never changes when requesting a different format. */
    data class UserAgentOption(val label: String, val value: String)
    internal fun nativeAgent(): String = "Vento/${BuildConfig.VERSION_NAME}"

    fun userAgentOptions(): List<UserAgentOption> = listOf(UserAgentOption("Vento", nativeAgent()))
    fun userAgent(context: Context): String = nativeAgent()
    fun userAgentLabel(context: Context): String = "Vento"
    fun setUserAgent(context: Context, value: String) {
        require(value == nativeAgent()) { "Vento использует только собственное имя приложения." }
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().remove("user_agent").apply()
    }

    private val formatOptions = listOf(
        UserAgentOption("Как у провайдера", NATIVE),
        UserAgentOption("Xray JSON", XRAY),
        UserAgentOption("sing-box JSON", SINGBOX),
        UserAgentOption("Mihomo / Clash YAML", MIHOMO)
    )

    fun sourceOptions(): List<UserAgentOption> =
        listOf(UserAgentOption("Авто · полный список", AUTO)) + formatOptions

    internal fun normalizeMode(mode: String?): String =
        if (mode == NATIVE || mode == XRAY || mode == SINGBOX || mode == MIHOMO) mode else AUTO

    fun sourceMode(context: Context, url: String): String {
        val prefs = context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
        val mode = prefs.getString("client_mode_${SubscriptionKey.key(prefs, url)}", null)
        // Old @compare, Happ, INCY, engine and other agents all migrate to
        // native auto-format discovery, not to another application's identity.
        return normalizeMode(mode)
    }

    internal fun storedMode(mode: String): String = normalizeMode(mode)

    internal fun formatHeaders(mode: String): Map<String, String> = linkedMapOf(
        "User-Agent" to nativeAgent(),
        "Accept" to when (mode) {
            XRAY, SINGBOX -> "application/json, text/plain;q=0.8, */*;q=0.1"
            MIHOMO -> "application/x-yaml, text/yaml, application/yaml, text/plain;q=0.8, */*;q=0.1"
            else -> "application/json, application/x-yaml, text/plain, */*;q=0.1"
        }
    )

    @Synchronized
    fun headers(context: Context, selectedAgent: String = NATIVE): Map<String, String> {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val hwid = prefs.getString(KEY_HWID, null)
            ?.takeIf { runCatching { UUID.fromString(it).toString() == it }.getOrDefault(false) }
            ?: UUID.randomUUID().toString().lowercase().also {
                // Commit before issuing concurrent requests: never create a second
                // device identity when the app is killed immediately after import.
                check(prefs.edit().putString(KEY_HWID, it).commit()) { "Не удалось сохранить ID устройства" }
            }
        val result = formatHeaders(selectedAgent).toMutableMap()
        if (prefs.getBoolean("send_hwid", true)) {
            result["x-hwid"] = hwid
            result["x-device-os"] = "android"
            result["x-ver-os"] = Build.VERSION.RELEASE.orEmpty().take(100)
            result["x-device-model"] = Build.MODEL.orEmpty().take(100)
        }
        // Never send another application's x-client, x-app-version or HWID alias.
        return result
    }

    /** Format routes are public Remnawave subscription paths, not fake client identities.
     * Keep the original URL's encoded path, query and origin; don't modify credentials.
     * For explicit format URLs do not append another suffix.
     */
    internal fun formatUrl(address: String, mode: String): String {
        val suffix = when (mode) {
            XRAY -> "json"
            SINGBOX -> "singbox"
            MIHOMO -> "mihomo"
            else -> return address
        }
        val url = address.toHttpUrlOrNull() ?: return address
        require(url.isHttps && url.username.isEmpty() && url.password.isEmpty()) { "Некорректный адрес подписки" }
        val path = url.encodedPath.trimEnd('/')
        val knownSuffixes = setOf("json", "v2ray-json", "singbox", "mihomo", "clash", "stash")
        val base = if (url.encodedPathSegments.count { it.isNotBlank() } > 1 &&
            path.substringAfterLast('/') in knownSuffixes) path.substringBeforeLast('/') else path
        return url.newBuilder().encodedPath("$base/$suffix").fragment(null).build().toString()
    }

    internal class SmallerSubscriptionException(val previous: Int, val received: Int) :
        IllegalStateException("Vento получил $received вместо $previous. Прежний полный список серверов сохранён; доступность форматов зависит от провайдера.")

    internal fun checkReplacement(
        previousSize: Int, previousWinner: String?, changingMode: Boolean, result: Download,
        previousGroups: Int = 0, protectGroups: Boolean = true,
        previousLabels: Map<String, Int> = emptyMap()
    ) {
        val count = result.parsed.entries.size
        val labelsPreserved = protectsPublications(result.parsed, previousLabels, previousGroups)
        if (count < previousSize && (changingMode || previousWinner != result.winner) && !labelsPreserved) {
            throw SmallerSubscriptionException(previousSize, count)
        }
        if (protectGroups && previousGroups > automaticGroupCount(result.parsed.groups)) {
            throw IllegalStateException("Провайдер прислал меньше групп AUTO. Прежняя структура подписки сохранена.")
        }
    }

    private fun automaticGroupCount(groups: List<SingBoxConfigImporter.Group>) =
        groups.count { it.isAutomatic() && !it.isUnavailable() && it.memberTags.isNotEmpty() }

    private fun publishedLabels(parsed: VpnSubscriptionParser.ParsedSubscription): Map<String, Int> {
        val profiles = parsed.entries.map { it.second }
        return logicalSubscriptionRows(profiles, subscriptionListPresentation(profiles, parsed.groups, true),
            encodeProviderOrder(parsed.entries, parsed.providerOrder)).map { row ->
                when (row) {
                    is SubscriptionServerRow.Node -> row.profile.name
                    is SubscriptionServerRow.Auto -> row.presented.group.name
                }
            }.groupingBy { it }.eachCount()
    }

    private fun protectsPublications(parsed: VpnSubscriptionParser.ParsedSubscription,
        previousLabels: Map<String, Int>, previousGroups: Int): Boolean {
        if (previousLabels.isEmpty() || automaticGroupCount(parsed.groups) <= previousGroups) return false
        val labels = publishedLabels(parsed)
        return previousLabels.all { (name, count) -> (labels[name] ?: 0) >= count }
    }

    /** Read persisted publication labels, not just physical identities. Unknown
     * old labels disable the exception rather than inventing previous coverage. */
    private fun previousPublicationLabels(ids: Set<String>, names: Map<String, String>,
        groups: List<SingBoxConfigImporter.Group>): Map<String, Int> {
        val groupOnly = groups.flatMapTo(hashSetOf()) { it.memberOnlyTags ?: it.memberTags }
        val independent = ids - groupOnly
        if (independent.any { names[it].isNullOrBlank() }) return emptyMap()
        return (groups.map { it.name } + independent.map { names.getValue(it) }).groupingBy { it }.eachCount()
    }

    internal fun candidates(mode: String): List<UserAgentOption> =
        if (normalizeMode(mode) == AUTO) formatOptions else listOf(formatOptions.first { it.value == mode })

    /** Only previously successful native formats may be reused. Legacy user agents
     * are never reused, including when a scheduled refresh has an old cached winner. */
    internal fun refreshCandidates(mode: String, previousWinner: String?, explicitMode: Boolean): List<UserAgentOption> {
        val options = candidates(mode)
        if (explicitMode || previousWinner == null) return options
        val cached = options.firstOrNull { it.value == previousWinner }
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
        val candidateAuto = automaticGroupCount(candidate.groups)
        val currentAuto = automaticGroupCount(current.groups)
        // A provider can publish a logical AUTO entry in JSON while the text
        // feed repeats endpoints. If every prior publication is still present
        // (labels and multiplicity), fewer internal candidates are not a loss
        // of visible rows. Never mix responses or sacrifice a missing node.
        if (candidateAuto != currentAuto) {
            val preferred = if (candidateAuto > currentAuto) candidate else current
            val other = if (preferred === candidate) current else candidate
            val preferredLabels = publishedLabels(preferred)
            if (publishedLabels(other).all { (name, count) -> (preferredLabels[name] ?: 0) >= count }) {
                return preferred === candidate
            }
        }
        // Equal physical coverage: explicit provider automatic groups outrank
        // a larger number of single-node JSON document wrappers. They represent
        // logical choices, not a count of physical aliases.
        if (candidateIds == currentIds && candidateAuto != currentAuto) {
            return candidateAuto > currentAuto
        }
        // When the physical coverage is equal, prefer actual named JSON document
        // boundaries instead of exposing the same candidates as a flat list.
        if (candidateIds == currentIds && docCount(candidate) != docCount(current)) {
            return docCount(candidate) > docCount(current)
        }
        if (candidate.entries.size != current.entries.size) return candidate.entries.size > current.entries.size
        // Equal physical coverage: don't pick a format that loses the provider's
        // labelled mobile publications simply because a flat response arrived first.
        if (candidateIds == currentIds) {
            fun mobileCoverage(parsed: VpnSubscriptionParser.ParsedSubscription): Set<String> {
                val profiles = parsed.entries.map { it.second }
                val rows = logicalSubscriptionRows(profiles,
                    subscriptionListPresentation(profiles, parsed.groups, true),
                    encodeProviderOrder(parsed.entries, parsed.providerOrder))
                return globalAutoScope(mapOf("source" to rows), emptyList()).cellularCandidates.keys
            }
            val candidateMobile = mobileCoverage(candidate)
            val currentMobile = mobileCoverage(current)
            if (candidateMobile != currentMobile) {
                if (candidateMobile.containsAll(currentMobile)) return true
                if (currentMobile.containsAll(candidateMobile)) return false
            }
        }
        // At equal node counts, keep the format with usable provider groups.
        fun coverage(parsed: VpnSubscriptionParser.ParsedSubscription): Int {
            val ids = parsed.entries.mapTo(hashSetOf()) { it.second.identity }
            return parsed.groups.filterNot { it.isUnavailable() }.flatMap { it.memberTags }.filter { it in ids }.toSet().size
        }
        val a = coverage(candidate)
        val b = coverage(current)
        if (a != b) return a > b
        if (candidateIds == currentIds) {
            val aLabels = publishedLabels(candidate)
            val bLabels = publishedLabels(current)
            val aCovers = bLabels.all { (label, count) -> (aLabels[label] ?: 0) >= count }
            val bCovers = aLabels.all { (label, count) -> (bLabels[label] ?: 0) >= count }
            if (aCovers != bCovers) return aCovers
            val aUnavailable = candidate.groups.count { it.isUnavailable() }
            val bUnavailable = current.groups.count { it.isUnavailable() }
            if (aUnavailable != bUnavailable && aLabels == bLabels) return aUnavailable < bUnavailable
        }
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
        reuseFirst: Boolean = false,
        previousGroups: Int = 0,
        previousLabels: Map<String, Int> = emptyMap()
    ): Download {
        val results = mutableListOf<String>()
        var best: Download? = null
        var firstFailure: Exception? = null
        for (format in formats) {
            val label = format.label
            val response = try {
                fetch(format)
            } catch (error: Exception) {
                // A missing optional format is not a reason to identify as another app.
                // Base denial, rate limits, device-limit signals and transport errors stop discovery.
                val absentFormat = formats.size > 1 && format.value != NATIVE &&
                    error is SubscriptionHttpException && error.isOptionalFormatUnavailable
                if (absentFormat) {
                    results += "$label — недоступен"
                    firstFailure = firstFailure ?: error
                    continue
                }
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
            val labels = publishedLabels(parsed)
            val logical = labels.values.sum()
            val disabled = parsed.groups.count { it.isUnavailable() }
            results += "$label: $count / $logical · недост. $disabled · AUTO ${automaticGroupCount(parsed.groups)}"
            val current = best
            fun suitable(p: VpnSubscriptionParser.ParsedSubscription) =
                automaticGroupCount(p.groups) >= previousGroups &&
                    (p.entries.size >= previousSize || protectsPublications(p, previousLabels, previousGroups))
            val prefer = current == null || when {
                suitable(parsed) != suitable(current.parsed) -> suitable(parsed)
                else -> isPreferred(parsed, current.parsed)
            }
            if (prefer) best = Download(response, parsed, format.value, "")
            if (reuseFirst && format == formats.first() && firstFailure == null) {
                // No extra paid-provider requests on group loss. The caller
                // rejects the replacement and retains the previous catalog.
                if (automaticGroupCount(parsed.groups) < previousGroups) break
                // A same-size cached response may have lost provider labels.
                // Compare native alternatives before choosing it; legitimate
                // provider renames are still accepted by ordinary ranking.
                val preservesLabels = previousLabels.all { (name, copies) -> (labels[name] ?: 0) >= copies }
                if (count >= previousSize && preservesLabels) break
            }
        }
        val selected = best ?: throw (firstFailure ?: IllegalArgumentException("Подписка пуста"))
        if (firstFailure != null && selected.parsed.entries.size < previousSize &&
            !protectsPublications(selected.parsed, previousLabels, previousGroups)) {
            error("Не все форматы загрузились. Сохранён прежний список ($previousSize серверов).")
        }
        val stats = selected.parsed.linkStats
        if (stats != null && (stats.rejected > 0 || stats.duplicates > 0)) {
            results += "отклонено: ${stats.rejected}, повторов: ${stats.duplicates}"
        }
        return selected.copy(counts = results.joinToString(" · "))
    }

    internal fun requiresFormatDiscovery(requestedMode: String?, presentationSchema: Int): Boolean =
        requestedMode != null || presentationSchema < com.vento.vpn.core.profile.SUBSCRIPTION_PRESENTATION_SCHEMA

    /** Local pasted/YAML documents may reference remote provider URLs. Lazily
     * choose one route only if a provider is actually fetched. */
    internal fun providerDownloader(context: Context): (String, Map<String, String>) -> SubscriptionFetchResult {
        val client by lazy { VlessSubscriptionClient(SubscriptionNetworkBinding.capture(context.applicationContext)) }
        return { url, headers -> client.downloadWithMetadata(url, headers) }
    }

    fun load(context: Context, url: String, background: Boolean = false, requestedMode: String? = null, approvedSize: Pair<Int, Int>? = null): Download =
        load(context, url, background, requestedMode, approvedSize, null)

    internal fun load(context: Context, url: String, background: Boolean, requestedMode: String? = null,
        approvedSize: Pair<Int, Int>? = null, backgroundPermit: SubscriptionRefreshPermit?,
        foregroundPermit: SubscriptionRefreshPermit? = null): Download {
        check(backgroundPermit == null || background && backgroundPermit.isCurrent()) { "Фоновое обновление отменено" }
        check(foregroundPermit == null || !background && foregroundPermit.isCurrent()) { "Обновление устарело" }
        val prefs = context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
        val key = SubscriptionKey.key(prefs, url)
        val currentMode = sourceMode(context, url)
        val winner = prefs.getString("client_winner_$key", null)
        // Ordinary refresh (manual button or scheduled) should use the previously
        // successful Vento format. Explicit format/Auto selection and migration
        // from an old flattened list still perform full discovery.
        val needsDiscovery = requiresFormatDiscovery(requestedMode, prefs.getInt("presentation_schema_$key", 0))
        val options = refreshCandidates(requestedMode ?: currentMode, winner, needsDiscovery)
        val cached = options.firstOrNull { it.value == winner }
        val reuse = !needsDiscovery && cached != null
        val formats = if (reuse) options.sortedBy { it != cached } else options
        val binding = SubscriptionNetworkBinding.capture(context, backgroundPermit ?: foregroundPermit)
        val client = VlessSubscriptionClient(binding)
        val previousIds = prefs.getStringSet("profiles_$key", emptySet()).orEmpty()
        val previous = previousIds.size
        val oldGroups = SingBoxConfigImporter.decodeGroups(prefs.getString("groups_$key", null))
        val previousGroups = automaticGroupCount(oldGroups)
        val previousLabels = previousPublicationLabels(previousIds,
            decodeSubscriptionProfileNames(prefs.getString("profile_names_$key", null)), oldGroups)
        return choose(formats, previous, { option ->
            client.downloadWithMetadata(formatUrl(url, option.value), headers(context, option.value))
        }, { response, option ->
            binding.requireCurrent()
            SubscriptionImportPipeline.parseDetailed(response.payload, response.effectiveUrl ?: url,
                headers(context, option.value), client::downloadWithMetadata)
        }, reuseFirst = reuse, previousGroups = previousGroups, previousLabels = previousLabels).also { result ->
            binding.requireCurrent()
            val parsed = result.parsed
            val presentation = subscriptionListPresentation(parsed.entries.map { it.second }, parsed.groups, true)
            DiagnosticsStore(context).add("SUBSCRIPTION_FORMAT build=${BuildConfig.CI_RUN_NUMBER} identity=Vento format=${result.fetched.responseFormat} physical=${parsed.entries.size} logical=${presentation.rootProfiles.size + presentation.groups.size} groups=${parsed.groups.size} xray_docs=${parsed.groups.count { it.type.startsWith("xray") }} headers=${parsed.groups.count { it.isHeader() }} unavailable=${parsed.groups.count { it.isUnavailable() }} formats=${result.counts}")
            val explicitFormat = requestedMode != null && requestedMode != AUTO
            if (!explicitFormat || approvedSize != (previous to result.parsed.entries.size)) {
                checkReplacement(previous, winner, requestedMode != null && requestedMode != currentMode, result,
                    previousGroups = previousGroups, protectGroups = !explicitFormat, previousLabels = previousLabels)
            }
            // During the one-time migration from impersonated clients, don't silently
            // flatten existing provider AUTO/LTE documents even at equal node counts.
            if (winner != null && formatOptions.none { it.value == winner }) {
                val previousGroups = com.vento.vpn.core.profile.SingBoxConfigImporter.decodeGroups(
                    prefs.getString("groups_$key", null))
                if (previousGroups.size > parsed.groups.size && parsed.entries.size <= previous) {
                    error("Vento получил неполную структуру групп. Прежние группы и серверы сохранены.")
                }
            }
        }
    }
}
