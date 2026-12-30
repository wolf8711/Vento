package com.vento.vpn.platform

import android.content.Context
import com.vento.vpn.core.profile.ProviderAutoGroupTarget

/** Exact source data only. Keep the opaque serialized catalog off the UI
 * parsing path and never include it in diagnostic strings. */
internal class ProviderAutoGroupPublication private constructor(
    private val sourceKey: String,
    private val sourceUrls: Set<String>,
    private val ids: Set<String>,
    private val encoded: String,
    private val rawPolicy: String?,
    private val updated: Long,
    private val refreshGeneration: Long
) {
    override fun toString() = "ProviderAutoGroupPublication(redacted)"

    /** Cache-only publication check: no decoding, hash or config construction
     * on the service command thread. Must run under the refresh mutation lock
     * together with the caller's short status update. */
    fun matchesCurrent(context: Context): Boolean = synchronized(SubscriptionMutationLock.lock) {
        runCatching {
            val prefs = context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
            prefs.getStringSet("urls", emptySet()) == sourceUrls &&
                prefs.getStringSet("profiles_$sourceKey", emptySet()) == ids &&
                prefs.getString("groups_$sourceKey", null) == encoded &&
                prefs.getString("runtime_policy_$sourceKey", null) == rawPolicy &&
                prefs.getLong("updated_$sourceKey", 0L) == updated &&
                prefs.getLong("refresh_generation_$sourceKey", 0L) == refreshGeneration
        }.getOrDefault(false)
    }

    companion object {
        /** Worker-side snapshot and validation under the same lock as refresh. */
        fun capture(context: Context, sourceKey: String, target: ProviderAutoGroupTarget,
                    candidate: String? = null): ProviderAutoGroupPublication? =
            synchronized(SubscriptionMutationLock.lock) {
                val prefs = context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)
                val urls = prefs.getStringSet("urls", emptySet()).orEmpty()
                if (sourceKey.isBlank() || urls.count { SubscriptionKey.stable(it) == sourceKey } != 1)
                    return@synchronized null
                val ids = prefs.getStringSet("profiles_$sourceKey", null)?.toSet() ?: return@synchronized null
                val encoded = prefs.getString("groups_$sourceKey", null) ?: return@synchronized null
                if (!target.matches(encoded, ids, candidate)) null
                else ProviderAutoGroupPublication(sourceKey, urls.toSet(), ids, encoded,
                    prefs.getString("runtime_policy_$sourceKey", null),
                    prefs.getLong("updated_$sourceKey", 0L), prefs.getLong("refresh_generation_$sourceKey", 0L))
            }
    }
}

internal fun providerAutoGroupCurrent(
    context: Context, sourceKey: String, target: ProviderAutoGroupTarget, candidate: String? = null
): Boolean = ProviderAutoGroupPublication.capture(context, sourceKey, target, candidate) != null
