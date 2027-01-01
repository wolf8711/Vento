package com.vento.vpn.ui

import android.content.Context
import android.content.SharedPreferences
import com.vento.vpn.BuildConfig
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.VpnSubscriptionParser
import com.vento.vpn.core.profile.SingBoxConfigImporter
import com.vento.vpn.core.profile.SUBSCRIPTION_PRESENTATION_SCHEMA
import com.vento.vpn.core.profile.providerSortMode
import com.vento.vpn.core.profile.encodeSubscriptionProfileNames
import com.vento.vpn.core.profile.profilesToRemoveAfterSubscriptionRefresh
import com.vento.vpn.platform.SubscriptionRequestIdentity
import com.vento.vpn.platform.SubscriptionRefreshPermit
import com.vento.vpn.platform.SubscriptionMutationLock
import com.vento.vpn.platform.SubscriptionKey
import com.vento.vpn.platform.recordProviderInterval
import com.vento.vpn.platform.writeProviderMetadata

/** Foreground update intentionally does not inherit the automatic schedule permit.
 * Catalog generation and membership still gate publication under the mutation lock.
 * Invoked on the Home refresh worker thread, never the UI thread.
 */
internal fun refreshHomeSubscriptionResult(
    context: Context,
    subscriptionPrefs: SharedPreferences,
    store: VpnProfileStore,
    url: String,
    requestedMode: String? = null,
    approvedSize: Pair<Int, Int>? = null
): Result<Int> = runCatching {
    val refreshDiagnostics = DiagnosticsStore(context)
    refreshDiagnostics.add("HOME_REFRESH start build=${BuildConfig.CI_RUN_NUMBER}")
    val (keyAtStart, generation) = synchronized(SubscriptionMutationLock.lock) {
        check(url in subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty()) { "Подписка уже удалена" }
        SubscriptionKey.key(subscriptionPrefs, url) to SubscriptionMutationLock.generation(subscriptionPrefs, url)
    }
    // A user-requested refresh is independent of the schedule revision,
    // but actual deletion/replacement must cancel active HTTP I/O promptly.
    // The persistent catalog generation prevents revival after delete/re-add.
    val permit = SubscriptionRefreshPermit {
        url in subscriptionPrefs.getStringSet("urls", emptySet()).orEmpty() &&
            subscriptionPrefs.getLong("refresh_generation_$keyAtStart", 0L) == generation
    }
    val download = try {
        SubscriptionRequestIdentity.load(context, url, background = false, requestedMode = requestedMode,
            approvedSize = approvedSize, backgroundPermit = null, foregroundPermit = permit)
    } finally { permit.retire() }
    refreshDiagnostics.add("HOME_REFRESH formats=${download.counts}")
    val fetched = download.fetched
    refreshDiagnostics.add("HOME_REFRESH fetch status=${fetched.httpStatusCode} bytes=${fetched.responseBytes} format=${fetched.responseFormat} detected_uris=${fetched.detectedUriCount}")
    VpnSubscriptionParser.diagnosticLayers(fetched.payload).forEach { layer ->
        refreshDiagnostics.add("HOME_REFRESH decode $layer")
    }
    val parsedSubscription = download.parsed
    com.vento.vpn.platform.SubscriptionMutationLock.withCurrent(subscriptionPrefs, url, generation) {
        val entries = parsedSubscription.entries
        refreshDiagnostics.add("HOME_REFRESH parse profiles=${entries.size} unique_identities=${entries.map { it.second.identity }.distinct().size} groups=${parsedSubscription.groups.size}")
        if (parsedSubscription.skippedTypes.isNotEmpty()) refreshDiagnostics.add("HOME_REFRESH skipped_categories=${parsedSubscription.skippedTypes.size} types=${VpnSubscriptionParser.diagnosticSkippedSummary(parsedSubscription.skippedTypes)}")
        require(entries.isNotEmpty()) { "Подписка не содержит серверов" }
        val key = com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, url)
        val previousSubscriptionIds = subscriptionPrefs
            .getStringSet("profiles_$key", emptySet()).orEmpty()
        if (requestedMode == null || requestedMode == "@auto" || approvedSize != (previousSubscriptionIds.size to entries.size))
            SubscriptionRequestIdentity.checkReplacement(
            previousSubscriptionIds.size, subscriptionPrefs.getString("client_winner_$key", null),
            requestedMode != null && requestedMode != SubscriptionRequestIdentity.sourceMode(context, url), download
        )
        val saved = store.saveAllAndGetProfiles(entries)
        val newSubscriptionIds = entries.mapTo(mutableSetOf()) { it.second.identity }
        refreshDiagnostics.add("HOME_REFRESH source_membership parsed=${entries.size} unique=${newSubscriptionIds.size} previous=${previousSubscriptionIds.size}")
        val otherSubscriptionIds = subscriptionPrefs
            .getStringSet("urls", emptySet()).orEmpty()
            .asSequence()
            .filter { it != url }
            .flatMap { otherUrl ->
                subscriptionPrefs.getStringSet("profiles_${com.vento.vpn.platform.SubscriptionKey.key(subscriptionPrefs, otherUrl)}", emptySet()).orEmpty().asSequence()
            }
            .toSet()
        val obsoleteIds = previousSubscriptionIds - newSubscriptionIds - otherSubscriptionIds
        val editor = subscriptionPrefs.edit()
            .putStringSet("profiles_$key", newSubscriptionIds)
            .putString("provider_order_$key", com.vento.vpn.core.profile.encodeProviderOrder(entries, parsedSubscription.providerOrder))
            .putInt("provider_sort_$key", fetched?.providerSortMode ?: providerSortMode(parsedSubscription.metadata["subscriptions-sort-type"]) ?: 0)
            .putString("profile_names_$key", encodeSubscriptionProfileNames(entries))
            .putString("client_counts_$key", download.counts)
            .putString("client_winner_$key", download.winner)
            .putString("groups_$key", SingBoxConfigImporter.encodeGroups(parsedSubscription.groups))
            .putInt("presentation_schema_$key", SUBSCRIPTION_PRESENTATION_SCHEMA)
            .putString("runtime_policy_$key", parsedSubscription.runtimePolicy ?: "")
            .putLong("updated_$key", fetched.fetchedAtEpochMillis)
        if (subscriptionPrefs.contains("manual_selector_choices_$key")) com.vento.vpn.core.profile.reconcileStoredManualSelectorChoices(
            subscriptionPrefs.all["manual_selector_choices_$key"], parsedSubscription.groups, newSubscriptionIds
        )?.let { editor.putString("manual_selector_choices_$key", it) }
        writeProviderMetadata(editor, key, fetched)
        recordProviderInterval(subscriptionPrefs, editor, key, fetched.updateIntervalHours)
        if (requestedMode != null) {
            editor.putString("client_mode_$key", SubscriptionRequestIdentity.storedMode(requestedMode))
        }
        editor.putLong("refresh_generation_$key", generation + 1L)
        check(editor.commit())
        refreshDiagnostics.add("HOME_REFRESH membership_saved source_profiles=${newSubscriptionIds.size} obsolete=${obsoleteIds.size} other_sources=${otherSubscriptionIds.size}")
        if (obsoleteIds.isNotEmpty()) {
            store.removeAll(profilesToRemoveAfterSubscriptionRefresh(saved, obsoleteIds, newSubscriptionIds, otherSubscriptionIds))
        }
        com.vento.vpn.platform.SubscriptionAutoRefresh.schedule(context, url, fetched.updateIntervalHours)
        newSubscriptionIds.size
    }
}
