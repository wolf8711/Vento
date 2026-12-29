package com.vento.vpn.platform

import android.content.Context
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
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

object SubscriptionAutoRefresh {
    private const val PREFS = "vento_subscriptions"
    private const val DEFAULT_INTERVAL_HOURS = 6L

    fun schedule(context: Context, url: String, intervalHours: Long? = null) {
        if (!url.startsWith("https://", true)) return
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        synchronized(SubscriptionMutationLock.lock) {
            if (url !in prefs.getStringSet("urls", emptySet()).orEmpty()) {
                WorkManager.getInstance(context).cancelUniqueWork(uniqueName(url))
                WorkManager.getInstance(context).cancelUniqueWork(SubscriptionKey.legacyUniqueName(url))
                return@synchronized
            }
        val key = SubscriptionKey.key(prefs, url)
        WorkManager.getInstance(context).cancelUniqueWork(SubscriptionKey.legacyUniqueName(url))
        val enabled = prefs.getBoolean("auto_refresh_$key", true)
        val uniqueName = uniqueName(url)
        if (!enabled) {
            WorkManager.getInstance(context).cancelUniqueWork(uniqueName)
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
            .setInputData(workDataOf(SubscriptionRefreshWorker.KEY_URL to url))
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

    fun cancel(context: Context, url: String) {
        WorkManager.getInstance(context).cancelUniqueWork(uniqueName(url))
        WorkManager.getInstance(context).cancelUniqueWork(SubscriptionKey.legacyUniqueName(url))
    }

    fun uniqueName(url: String): String = "vento-subscription-${SubscriptionKey.stable(url)}"
}

class SubscriptionRefreshWorker(
    appContext: Context,
    params: WorkerParameters
) : Worker(appContext, params) {
    override fun doWork(): Result {
        val url = inputData.getString(KEY_URL)?.takeIf { it.startsWith("https://", true) }
            ?: return Result.failure()
        return runCatching {
            val prefs = applicationContext.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
            val generation = SubscriptionMutationLock.generation(prefs, url)
            val key = SubscriptionKey.key(prefs, url)
            val previousUpdate = prefs.getLong("updated_$key", 0L)
            // A WorkManager retry/update can run before its intended interval.
            // Check live state again, especially after import, manual refresh,
            // deletion or an auto-refresh switch change.
            if (url !in prefs.getStringSet("urls", emptySet()).orEmpty() ||
                !prefs.getBoolean("auto_refresh_$key", true)) return Result.success()
            val interval = prefs.getLong("interval_hours_$key", DEFAULT_REFRESH_HOURS).coerceIn(1L, 720L)
            if (refreshDelayMillis(System.currentTimeMillis(), previousUpdate, interval) > 0L)
                return Result.success()
            val download = SubscriptionRequestIdentity.load(applicationContext, url, background = true)
            val fetched = download.fetched
            val parsed = download.parsed
            SubscriptionMutationLock.withCurrent(prefs, url, generation) {
            val entries = parsed.entries
            require(entries.isNotEmpty()) { "Подписка не содержит профилей" }
            // A manual refresh may have found a larger response while this worker waited.
            if (prefs.getLong("updated_$key", 0L) != previousUpdate ||
                !prefs.getBoolean("auto_refresh_$key", true)) return@withCurrent Result.success()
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
            fetched.uploadBytes?.let { editor.putLong("upload_$key", it) } ?: editor.remove("upload_$key")
            fetched.downloadBytes?.let { editor.putLong("download_$key", it) } ?: editor.remove("download_$key")
            fetched.totalBytes?.let { editor.putLong("total_$key", it) } ?: editor.remove("total_$key")
            fetched.expiresAtEpochSeconds?.let { editor.putLong("expire_$key", it) } ?: editor.remove("expire_$key")
            fetched.title?.let { editor.putString("title_$key", it) } ?: editor.remove("title_$key")
            fetched.description?.let { editor.putString("description_$key", it) } ?: editor.remove("description_$key")
            fetched.supportUrl?.let { editor.putString("support_$key", it) } ?: editor.remove("support_$key")
            fetched.supportEmail?.let { editor.putString("support_email_$key", it) } ?: editor.remove("support_email_$key")
            fetched.announceUrl?.let { editor.putString("announce_url_$key", it) } ?: editor.remove("announce_url_$key")
            fetched.webPageUrl?.let { editor.putString("webpage_$key", it) } ?: editor.remove("webpage_$key")
            fetched.renewUrl?.let { editor.putString("renew_$key", it) } ?: editor.remove("renew_$key")
            fetched.subExpireEnabled?.let { editor.putBoolean("sub_expire_$key", it) } ?: editor.remove("sub_expire_$key")
            fetched.subExpireButtonLink?.let { editor.putString("sub_expire_link_$key", it) } ?: editor.remove("sub_expire_link_$key")
            fetched.subInfoText?.let { editor.putString("sub_info_text_$key", it) } ?: editor.remove("sub_info_text_$key")
            fetched.subInfoColor?.let { editor.putString("sub_info_color_$key", it) } ?: editor.remove("sub_info_color_$key")
            fetched.subInfoButtonText?.let { editor.putString("sub_info_button_text_$key", it) } ?: editor.remove("sub_info_button_text_$key")
            fetched.subInfoButtonLink?.let { editor.putString("sub_info_button_link_$key", it) } ?: editor.remove("sub_info_button_link_$key")
            fetched.deviceLimitMessage?.let { editor.putString("device_limit_message_$key", it) } ?: editor.remove("device_limit_message_$key")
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
            if (error is StaleSubscriptionRefreshException) Result.success()
            else if (runAttemptCount < 5) Result.retry() else Result.failure()
        }
    }

    companion object {
        const val KEY_URL = "subscription_url"
        private const val DEFAULT_REFRESH_HOURS = 6L
    }
}
