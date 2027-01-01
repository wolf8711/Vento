package com.vento.vpn.platform

import android.content.Context
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.profilesToRemoveAfterSubscriptionRefresh
import java.util.concurrent.TimeUnit

/** Collision-resistant preference/WorkManager key with one-time migration from Java hashCode keys. */
object SubscriptionKey {
    internal fun hasLegacyKeyCollision(url: String, urls: Set<String>): Boolean =
        urls.any { it != url && it.hashCode() == url.hashCode() }

    internal fun shouldMigrateLegacyKey(markerSet: Boolean, url: String, urls: Set<String>): Boolean =
        !markerSet && !hasLegacyKeyCollision(url, urls)

    private val prefixes = setOf(
        "profiles", "profile_names", "provider_order", "provider_sort", "presentation_schema", "presentation_attempt", "client_counts", "client_winner", "client_mode", "groups", "runtime_policy", "updated", "upload", "download", "total", "expire",
        "title", "description", "support", "support_email", "announce_url", "webpage", "renew", "sub_expire", "sub_expire_link",
        "sub_info_text", "sub_info_color", "sub_info_button_text", "sub_info_button_link",
        "device_limit_message", "provider_interval_hours", "interval_hours", "auto_refresh",
        "custom_interval_hours", "local_group", "initial_ping_pending", "custom_title",
        "selected_profile", "refresh_generation"
    )

    fun stable(value: String): String = com.vento.vpn.core.profile.sha256ProfileHex(value).take(32)

    fun key(prefs: android.content.SharedPreferences, value: String): String {
        val stableKey = stable(value)
        val marker = "subscription_key_migrated_$stableKey"
        // Most UI lookups are already migrated. Do not wait on a migration/commit
        // performed by another thread on every ordinary key lookup.
        if (prefs.getBoolean(marker, false)) return stableKey
        synchronized(this) {
            if (prefs.getBoolean(marker, false)) return stableKey
            val urls = prefs.getStringSet("urls", emptySet()).orEmpty()
            if (shouldMigrateLegacyKey(prefs.getBoolean(marker, false), value, urls)) {
                val legacyKey = value.hashCode().toString()
                val editor = prefs.edit()
                prefs.all.forEach { (oldName, stored) ->
                    val prefix = prefixes.firstOrNull { oldName == "${it}_$legacyKey" } ?: return@forEach
                    val newName = "${prefix}_$stableKey"
                    if (prefs.contains(newName)) return@forEach
                    when (stored) {
                        is String -> editor.putString(newName, stored)
                        is Boolean -> editor.putBoolean(newName, stored)
                        is Int -> editor.putInt(newName, stored)
                        is Long -> editor.putLong(newName, stored)
                        is Float -> editor.putFloat(newName, stored)
                        is Set<*> -> editor.putStringSet(newName, stored.filterIsInstance<String>().toSet())
                    }
                }
                check(editor.putBoolean(marker, true).commit()) {
                    "Не удалось обновить ключи подписки"
                }
            } else if (!prefs.getBoolean(marker, false)) {
                // A legacy hash shared by multiple URLs has no recoverable owner.
                // Permanently block migration; never assign its shared state to whichever URL remains.
                check(prefs.edit().putBoolean(marker, true).commit()) {
                    "Не удалось обновить ключи подписки"
                }
            }
        }
        return stableKey
    }

    fun legacyUniqueName(value: String): String = "vento-subscription-${value.hashCode()}"
}

internal class StaleSubscriptionRefreshException : IllegalStateException("Подписка была удалена или заменена во время обновления")

/** Serializes refresh commits with subscription deletion and rejects stale downloads. */
object SubscriptionMutationLock {
    val lock = Any()

    fun generation(prefs: android.content.SharedPreferences, url: String): Long =
        prefs.getLong("refresh_generation_${SubscriptionKey.key(prefs, url)}", 0L)

    fun <T> withCurrent(
        prefs: android.content.SharedPreferences,
        url: String,
        expectedGeneration: Long,
        action: () -> T
    ): T = synchronized(lock) {
        val exists = url in prefs.getStringSet("urls", emptySet()).orEmpty()
        if (!exists || generation(prefs, url) != expectedGeneration) throw StaleSubscriptionRefreshException()
        action()
    }

    fun invalidate(prefs: android.content.SharedPreferences, url: String) = synchronized(lock) {
        val key = "refresh_generation_${SubscriptionKey.key(prefs, url)}"
        check(prefs.edit().putLong(key, generation(prefs, url) + 1L).commit()) {
            "Не удалось отменить устаревшее обновление подписки"
        }
    }
}

/** Startup refresh is independent of the periodic interval, but cannot
 * duplicate a due periodic request or repeatedly contact a provider. */
internal object SubscriptionLaunchRefreshPolicy {
    const val MIN_AGE_MS = 15 * 60_000L
    const val MAX_PENDING_MS = 10 * 60_000L
    fun eligible(now: Long, updated: Long, lastAttempt: Long, interval: Long): Boolean =
        updated in 1..now && now - updated >= MIN_AGE_MS &&
            (lastAttempt == 0L || lastAttempt in 1..now && now - lastAttempt >= MIN_AGE_MS) &&
            refreshDelayMillis(now, updated, interval) > 0
    fun freshRequest(now: Long, requested: Long): Boolean =
        requested in 1..now && now - requested <= MAX_PENDING_MS
}

object SubscriptionAutoRefresh {
    private const val PREFS = "vento_subscriptions"
    private const val DEFAULT_INTERVAL_HOURS = 6L
    const val LAUNCH_ENABLED = "launch_refresh_enabled"
    internal const val LAUNCH_REVISION = "launch_refresh_revision"
    private const val LAUNCH_TAG = "vento-subscription-launch-refresh"
    private val launchSynced = java.util.concurrent.atomic.AtomicBoolean(false)

    internal fun sourceRevision(prefs: android.content.SharedPreferences, key: String): Long =
        prefs.getLong("auto_refresh_revision_$key", 0L)

    /** Both settings screens use one durable mutation. Earlier background
     * jobs cannot revive after a quick off/on or an interval change. The
     * independent catalog generation is intentionally unchanged so manual
     * user refreshes are not cancelled by background scheduling preferences. */
    fun applySourceSettings(context: Context, url: String, enabled: Boolean, hours: Long, custom: Boolean) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        synchronized(SubscriptionMutationLock.lock) {
            check(url in prefs.getStringSet("urls", emptySet()).orEmpty()) { "Подписка уже удалена" }
            val key = SubscriptionKey.key(prefs, url)
            val interval = hours.coerceIn(1L, 720L)
            val changed = prefs.getBoolean("auto_refresh_$key", true) != enabled ||
                prefs.getBoolean("custom_interval_hours_$key", false) != custom ||
                prefs.getLong("interval_hours_$key", DEFAULT_INTERVAL_HOURS) != interval
            val editor = prefs.edit().putBoolean("auto_refresh_$key", enabled)
                .putBoolean("custom_interval_hours_$key", custom).putLong("interval_hours_$key", interval)
            if (changed) editor.putLong("auto_refresh_revision_$key", sourceRevision(prefs,key)+1L)
            check(editor.commit()) { "Не удалось сохранить автообновление" }
            if (changed) WorkManager.getInstance(context).cancelUniqueWork(launchName(url))
            schedule(context,url,interval)
        }
    }

    fun schedule(context: Context, url: String, intervalHours: Long? = null) {
        if (!url.startsWith("https://", true)) return
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        synchronized(SubscriptionMutationLock.lock) {
            if (url !in prefs.getStringSet("urls", emptySet()).orEmpty()) {
                WorkManager.getInstance(context).cancelUniqueWork(uniqueName(url))
                WorkManager.getInstance(context).cancelUniqueWork(launchName(url))
                WorkManager.getInstance(context).cancelUniqueWork(SubscriptionKey.legacyUniqueName(url))
                return@synchronized
            }
        val key = SubscriptionKey.key(prefs, url)
        WorkManager.getInstance(context).cancelUniqueWork(SubscriptionKey.legacyUniqueName(url))
        val enabled = prefs.getBoolean("auto_refresh_$key", true)
        val uniqueName = uniqueName(url)
        if (!enabled) {
            WorkManager.getInstance(context).cancelUniqueWork(uniqueName)
            WorkManager.getInstance(context).cancelUniqueWork(launchName(url))
            return
        }
        val customInterval = prefs.getBoolean("custom_interval_hours_$key", false)
        val interval = (if (customInterval) prefs.getLong("interval_hours_$key", DEFAULT_INTERVAL_HOURS)
            else intervalHours ?: prefs.getLong("interval_hours_$key", DEFAULT_INTERVAL_HOURS))
            .coerceIn(1L, 720L)
        val request = PeriodicWorkRequestBuilder<SubscriptionRefreshWorker>(
            interval, TimeUnit.HOURS
        )
            .setConstraints(
                Constraints.Builder()
                    .setRequiredNetworkType(NetworkType.CONNECTED)
                    .build()
            )
            .setInitialDelay(refreshDelayMillis(System.currentTimeMillis(),
                prefs.getLong("updated_$key", 0L), interval), TimeUnit.MILLISECONDS)
            .setInputData(workDataOf(SubscriptionRefreshWorker.KEY_URL to url,
                SubscriptionRefreshWorker.KEY_SOURCE_REVISION to sourceRevision(prefs,key)))
            .addTag("vento-subscription-refresh")
            .build()
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            uniqueName,
            ExistingPeriodicWorkPolicy.UPDATE,
            request
        )
        }
    }

    fun syncAll(context: Context) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        prefs.getStringSet("urls", emptySet()).orEmpty()
            .filter { it.startsWith("https://", true) }
            .forEach { url -> schedule(context, url) }
    }

    fun setLaunchEnabled(context: Context, enabled: Boolean): Boolean {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        // Linearize the switch with refresh commit, scheduling and admission.
        // Persist the revision before acknowledging: off/on must not revive
        // a queued job even across a process restart. Called from IO.
        return synchronized(SubscriptionMutationLock.lock) {
            val next = prefs.getLong(LAUNCH_REVISION,0L)+1L
            val saved = prefs.edit().putBoolean(LAUNCH_ENABLED,enabled).putLong(LAUNCH_REVISION,next).commit()
            if (!enabled) WorkManager.getInstance(context).cancelAllWorkByTag(LAUNCH_TAG)
            saved
        }
    }

    /** Called once on cold process startup, after periodic scheduling. All
     * fetches still use the existing protected background Worker. */
    fun syncOnLaunch(context: Context) {
        if (!launchSynced.compareAndSet(false,true)) return
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        synchronized(SubscriptionMutationLock.lock) {
            if (!prefs.getBoolean(LAUNCH_ENABLED,false)) return
            val now = System.currentTimeMillis()
            val revision = prefs.getLong(LAUNCH_REVISION,0L)
            prefs.getStringSet("urls",emptySet()).orEmpty().filter { it.startsWith("https://",true) }.forEach { url ->
                val key = SubscriptionKey.key(prefs,url)
                val updated = prefs.getLong("updated_$key",0L)
                val interval = prefs.getLong("interval_hours_$key",DEFAULT_INTERVAL_HOURS).coerceIn(1L,720L)
                if (prefs.getBoolean("auto_refresh_$key",true) &&
                    SubscriptionLaunchRefreshPolicy.eligible(now,updated,prefs.getLong("launch_attempt_$key",0L),interval)) {
                    val request = OneTimeWorkRequestBuilder<SubscriptionRefreshWorker>()
                        .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                        .setInputData(workDataOf(SubscriptionRefreshWorker.KEY_URL to url,
                            SubscriptionRefreshWorker.KEY_LAUNCH_AT to now,
                            SubscriptionRefreshWorker.KEY_LAUNCH_REVISION to revision,
                            SubscriptionRefreshWorker.KEY_LAUNCH_UPDATED to updated,
                            SubscriptionRefreshWorker.KEY_LAUNCH_GENERATION to SubscriptionMutationLock.generation(prefs,url),
                            SubscriptionRefreshWorker.KEY_SOURCE_REVISION to sourceRevision(prefs,key)))
                        .addTag(LAUNCH_TAG).build()
                    WorkManager.getInstance(context).enqueueUniqueWork(launchName(url),ExistingWorkPolicy.KEEP,request)
                }
            }
        }
    }

    fun launchName(url: String): String = "vento-subscription-launch-${SubscriptionKey.stable(url)}"

    fun cancel(context: Context, url: String) {
        WorkManager.getInstance(context).cancelUniqueWork(launchName(url))
        WorkManager.getInstance(context).cancelUniqueWork(uniqueName(url))
        WorkManager.getInstance(context).cancelUniqueWork(SubscriptionKey.legacyUniqueName(url))
    }

    fun uniqueName(url: String): String = "vento-subscription-${SubscriptionKey.stable(url)}"
}

class SubscriptionRefreshWorker(
    appContext: Context,
    params: WorkerParameters
) : Worker(appContext, params) {
    private val activePermit = java.util.concurrent.atomic.AtomicReference<SubscriptionRefreshPermit?>(null)

    override fun onStopped() {
        activePermit.get()?.retire()
        super.onStopped()
    }

    override fun doWork(): Result {
        val url = inputData.getString(KEY_URL)?.takeIf { it.startsWith("https://", true) }
            ?: return Result.failure()
        return try { runCatching {
            val prefs = applicationContext.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
            val generation = SubscriptionMutationLock.generation(prefs, url)
            val key = SubscriptionKey.key(prefs, url)
            val previousUpdate = prefs.getLong("updated_$key", 0L)
            val sourceRevision = inputData.getLong(KEY_SOURCE_REVISION,0L)
            // A WorkManager retry/update can run before its intended interval.
            // Check live state again, especially after import, manual refresh,
            // deletion or an auto-refresh switch change.
            if (url !in prefs.getStringSet("urls", emptySet()).orEmpty() ||
                !prefs.getBoolean("auto_refresh_$key", true) ||
                SubscriptionAutoRefresh.sourceRevision(prefs,key) != sourceRevision) return Result.success()
            val interval = prefs.getLong("interval_hours_$key", DEFAULT_REFRESH_HOURS).coerceIn(1L, 720L)
            val launchAt = inputData.getLong(KEY_LAUNCH_AT,0L)
            val launching = launchAt != 0L
            val launchRevision = inputData.getLong(KEY_LAUNCH_REVISION,-1L)
            var admittedAt = 0L
            if (launching) {
                admittedAt = synchronized(SubscriptionMutationLock.lock) {
                    val now = System.currentTimeMillis()
                    if (!prefs.getBoolean(SubscriptionAutoRefresh.LAUNCH_ENABLED,false) ||
                        prefs.getLong(SubscriptionAutoRefresh.LAUNCH_REVISION,0L) != launchRevision ||
                        url !in prefs.getStringSet("urls",emptySet()).orEmpty() ||
                        !prefs.getBoolean("auto_refresh_$key",true) ||
                        SubscriptionAutoRefresh.sourceRevision(prefs,key) != sourceRevision ||
                        inputData.getLong(KEY_LAUNCH_UPDATED,-1L) != prefs.getLong("updated_$key",0L) ||
                        inputData.getLong(KEY_LAUNCH_GENERATION,-1L) != SubscriptionMutationLock.generation(prefs,url) ||
                        !SubscriptionLaunchRefreshPolicy.freshRequest(now,launchAt) ||
                        !SubscriptionLaunchRefreshPolicy.eligible(now,previousUpdate,prefs.getLong("launch_attempt_$key",0L),interval))
                        0L
                    else if (prefs.edit().putLong("launch_attempt_$key",now).commit()) now else 0L
                }
                if (admittedAt == 0L) return Result.success()
            } else if (refreshDelayMillis(System.currentTimeMillis(), previousUpdate, interval) > 0L)
                return Result.success()
            val permit = SubscriptionRefreshPermit {
                !isStopped && url in prefs.getStringSet("urls", emptySet()).orEmpty() &&
                    prefs.getLong("refresh_generation_$key", 0L) == generation &&
                    prefs.getLong("updated_$key", 0L) == previousUpdate &&
                    prefs.getBoolean("auto_refresh_$key", true) &&
                    SubscriptionAutoRefresh.sourceRevision(prefs,key) == sourceRevision &&
                    if (launching) {
                        prefs.getBoolean(SubscriptionAutoRefresh.LAUNCH_ENABLED,false) &&
                            prefs.getLong(SubscriptionAutoRefresh.LAUNCH_REVISION,0L) == launchRevision &&
                            prefs.getLong("launch_attempt_$key",0L) == admittedAt &&
                            SubscriptionLaunchRefreshPolicy.freshRequest(System.currentTimeMillis(),launchAt) &&
                            refreshDelayMillis(System.currentTimeMillis(),previousUpdate,
                                prefs.getLong("interval_hours_$key",DEFAULT_REFRESH_HOURS).coerceIn(1L,720L)) > 0L
                    } else refreshDelayMillis(System.currentTimeMillis(), previousUpdate,
                        prefs.getLong("interval_hours_$key", DEFAULT_REFRESH_HOURS).coerceIn(1L, 720L)) == 0L
            }
            check(activePermit.compareAndSet(null, permit)) { "Обновление уже выполняется" }
            if (!permit.isCurrent()) return Result.success()
            val download = SubscriptionRequestIdentity.load(applicationContext, url, background = true, backgroundPermit = permit)
            if (!permit.isCurrent()) return Result.success()
            val fetched = download.fetched
            val parsed = download.parsed
            SubscriptionMutationLock.withCurrent(prefs, url, generation) {
            val entries = parsed.entries
            require(entries.isNotEmpty()) { "Подписка не содержит профилей" }
            // A manual refresh may have found a larger response while this worker waited.
            if (!permit.isCurrent()) return@withCurrent Result.success()
            val store = VpnProfileStore(applicationContext)
            store.migrateSubscriptionReferences(prefs)
            val previousIds = prefs.getStringSet("profiles_$key", emptySet()).orEmpty().toSet()
            val newIds = entries.mapTo(mutableSetOf()) { it.second.identity }
            val otherSubscriptionIds = prefs.getStringSet("urls", emptySet()).orEmpty()
                .asSequence()
                .filterNot { it == url }
                .flatMap { otherUrl ->
                    prefs.getStringSet("profiles_${SubscriptionKey.key(prefs, otherUrl)}", emptySet()).orEmpty().asSequence()
                }
                .toSet()
            val obsoleteIds = previousIds - newIds - otherSubscriptionIds
            val savedProfiles = store.saveAllAndGetProfiles(entries)
            val editor = prefs.edit()
                .putStringSet("profiles_$key", newIds)
                .putString("client_counts_$key", download.counts)
                .putString("client_winner_$key", download.winner)
                .putString("provider_order_$key", com.vento.vpn.core.profile.encodeProviderOrder(entries, parsed.providerOrder))
                .putInt("provider_sort_$key", fetched.providerSortMode ?: com.vento.vpn.core.profile.providerSortMode(parsed.metadata["subscriptions-sort-type"]) ?: 0)
                .putString("profile_names_$key", com.vento.vpn.core.profile.encodeSubscriptionProfileNames(entries))
                .putString("groups_$key", com.vento.vpn.core.profile.SingBoxConfigImporter.encodeGroups(parsed.groups))
                .putInt("presentation_schema_$key", com.vento.vpn.core.profile.SUBSCRIPTION_PRESENTATION_SCHEMA)
                .putString("runtime_policy_$key", parsed.runtimePolicy ?: "")
                .putLong("updated_$key", fetched.fetchedAtEpochMillis)
            if (prefs.contains("manual_selector_choices_$key")) com.vento.vpn.core.profile.reconcileStoredManualSelectorChoices(
                prefs.all["manual_selector_choices_$key"], parsed.groups, newIds
            )?.let { editor.putString("manual_selector_choices_$key", it) }
            writeProviderMetadata(editor, key, fetched)
            recordProviderInterval(prefs, editor, key, fetched.updateIntervalHours)
            check(editor.commit()) { "Не удалось сохранить обновлённую подписку" }
            if (obsoleteIds.isNotEmpty()) {
                // Remove only profiles no longer referenced by this or another subscription.
                store.removeAll(profilesToRemoveAfterSubscriptionRefresh(savedProfiles, obsoleteIds, newIds, otherSubscriptionIds))
            }
            SubscriptionAutoRefresh.schedule(applicationContext, url)
            Result.success()
            }
        }.getOrElse { error ->
            if (error is StaleSubscriptionRefreshException || activePermit.get()?.isCurrent() == false || isStopped) Result.success()
            // One startup attempt only: no repeated provider requests on failure.
            else if (inputData.getLong(KEY_LAUNCH_AT,0L)==0L && runAttemptCount < 5) Result.retry() else Result.failure()
        } } finally { activePermit.getAndSet(null)?.retire() }
    }

    companion object {
        const val KEY_URL = "subscription_url"
        const val KEY_SOURCE_REVISION = "subscription_source_revision"
        const val KEY_LAUNCH_AT = "subscription_launch_at"
        const val KEY_LAUNCH_REVISION = "subscription_launch_revision"
        const val KEY_LAUNCH_UPDATED = "subscription_launch_updated"
        const val KEY_LAUNCH_GENERATION = "subscription_launch_generation"
        private const val DEFAULT_REFRESH_HOURS = 6L
    }
}
