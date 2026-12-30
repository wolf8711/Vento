package com.vento.vpn.platform

import android.content.Context
import com.vento.vpn.core.profile.SingBoxConfigImporter
import com.vento.vpn.core.profile.SUBSCRIPTION_PRESENTATION_SCHEMA
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.VpnProfileStore
import com.vento.vpn.core.profile.sha256ProfileHex
import com.vento.vpn.core.protocol.TunnelOptions
import com.vento.vpn.core.routing.AppRoutingMode
import com.vento.vpn.core.routing.AppRoutingSettings
import org.json.JSONArray

/**
 * Inert, source-scoped snapshot of the exact provider row selected by the caller.
 * A displayed row is not a license to run a different, newly refreshed group;
 * neither membership aliases nor another subscription can supply missing leaves.
 *
 * This deliberately has no engine entry point. A matching snapshot is not a
 * route witness, health proof, activation permission, or proof of OS lockdown.
 */
internal object NativeProviderSourceSnapshot {
    class Staged internal constructor(
        val plan: NativeProviderCatalogPlan.Plan,
        private val fingerprint: String
    ) {
        fun matches(current: Staged?): Boolean = current != null && fingerprint == current.fingerprint
        override fun toString() = "NativeProviderSourceSnapshot(memberCount=${plan.membersByTag.size})"
    }

    fun create(
        sourceUrl: String,
        displayedGroup: SingBoxConfigImporter.Group,
        values: Map<String, *>,
        profiles: List<VpnProfile>,
        routing: AppRoutingSettings = AppRoutingSettings(),
        options: TunnelOptions = TunnelOptions()
    ): Staged? = runCatching {
        require(sourceUrl.isNotBlank())
        val key = SubscriptionKey.stable(sourceUrl)
        val urls = requireNotNull(values["urls"] as? Set<*>)
        require(urls.all { it is String } && sourceUrl in urls)
        require(urls.filterIsInstance<String>().count { SubscriptionKey.stable(it) == key } == 1)
        require(values["subscription_key_migrated_$key"] == true)
        require(values["presentation_schema_$key"] == SUBSCRIPTION_PRESENTATION_SCHEMA)
        // Missing or differently typed policy is not proof of an explicit empty policy.
        require(values["runtime_policy_$key"] == "")
        val updated = requireNotNull(values["updated_$key"] as? Long)
        require(updated > 0L)
        val generation = if ("refresh_generation_$key" in values) {
            requireNotNull(values["refresh_generation_$key"] as? Long)
        } else 0L
        require(generation >= 0)
        val rawIds = requireNotNull(values["profiles_$key"] as? Set<*>)
        require(rawIds.all { it is String && it.isNotBlank() })
        val ids = rawIds.filterIsInstance<String>().toSet()
        val encoded = requireNotNull(values["groups_$key"] as? String)
        // Even an otherwise undecodable row with the same tag is ambiguous.
        val encodedRows = JSONArray(encoded)
        val sameTag = (0 until encodedRows.length()).map { encodedRows.getJSONObject(it) }
            .count { it.opt("tag") == displayedGroup.tag }
        require(sameTag == 1)
        val group = SingBoxConfigImporter.decodeGroups(encoded).single { it.tag == displayedGroup.tag }
        require(SingBoxConfigImporter.encodeGroups(listOf(group)) ==
            SingBoxConfigImporter.encodeGroups(listOf(displayedGroup)))
        require(group.memberTags.all { it in ids })
        val members = profiles.filter { it.identity in group.memberTags }
        // Only the exact IDs are admissible, even if a legacy ID would resolve in the UI.
        require(members.size == group.memberTags.size &&
            members.map { it.identity }.toSet() == group.memberTags.toSet())

        // The currently staged runtime gate only covers full, non-split TUN.
        require(routing.mode == AppRoutingMode.ALL && routing.packages.isEmpty() &&
            routing.directCidrs.isEmpty() && routing.proxyCidrs.isEmpty())
        val plan = requireNotNull(NativeProviderCatalogPlan.create(key, group,
            members.map { NativeProviderCatalogPlan.Member(it, key, null) }, routing, options))
        // Length-prefix exactly captured values; keep only a process-local digest.
        // Changes to the generated config (including supported tunnel overrides)
        // also invalidate the snapshot. No provider URL or credentials are logged.
        val fingerprint = sha256ProfileHex(buildString {
            fun field(value: String) { append(value.length).append(':').append(value) }
            field(key); field(updated.toString()); field(generation.toString())
            field(encoded); field(ids.size.toString()); ids.sorted().forEach(::field)
            field(plan.config)
        })
        Staged(plan, fingerprint)
    }.getOrNull()
}

/** Worker-side snapshot adapter. Re-read the exact persisted inputs under the
 * mutation lock on EVERY check. A per-instance one-entry cache avoids rebuilding
 * dozens of JSON outbounds during repeated native flow witness validation.
 * A hit is an inert plan, not permission to publish/transfer traffic.
 */
internal class NativeProviderSourceSnapshotStore(context: Context) {
    private val profiles = VpnProfileStore(context)
    private val profilePreferences = context.getSharedPreferences("vento_profiles", Context.MODE_PRIVATE)
    private val subscriptions = context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE)

    // Raw profile serialization is part of the key, NOT only connection identity
    // or a refresh counter. Store the immutable strings already read from prefs.
    // Never log a key (it may contain credentials).
    private data class Input(
        val sourceUrl: String,
        val displayed: String,
        val values: Map<String, *>,
        val rawProfiles: String,
        val routing: AppRoutingSettings,
        val options: TunnelOptions
    ) {
        override fun toString() = "NativeProviderSourceInput(redacted)"
    }

    private class Cached(val input: Input, val staged: NativeProviderSourceSnapshot.Staged)
    // Access only under SubscriptionMutationLock.lock. No extra lifecycle lock.
    private var cached: Cached? = null

    fun capture(
        sourceUrl: String,
        displayedGroup: SingBoxConfigImporter.Group,
        routing: AppRoutingSettings,
        options: TunnelOptions
    ): NativeProviderSourceSnapshot.Staged? = read(sourceUrl, displayedGroup, routing, options, allowRebuild = true)

    /** Source-only publication lookup: exact persisted input comparison, never
     * decode profiles or build JSON on the lifecycle owner's publication path.
     * A cold or changed input denies publication even if rebuilding might
     * eventually produce an equivalent plan. The worker must prepare the cache. */
    fun captureCached(
        sourceUrl: String,
        displayedGroup: SingBoxConfigImporter.Group,
        routing: AppRoutingSettings,
        options: TunnelOptions
    ): NativeProviderSourceSnapshot.Staged? = read(sourceUrl, displayedGroup, routing, options, allowRebuild = false)

    private fun read(
        sourceUrl: String,
        displayedGroup: SingBoxConfigImporter.Group,
        routing: AppRoutingSettings,
        options: TunnelOptions,
        allowRebuild: Boolean
    ): NativeProviderSourceSnapshot.Staged? {
        val key = SubscriptionKey.stable(sourceUrl)
        val fields = setOf("urls", "subscription_key_migrated_$key", "presentation_schema_$key",
            "runtime_policy_$key", "updated_$key", "refresh_generation_$key", "profiles_$key", "groups_$key")
        val displayed = SingBoxConfigImporter.encodeGroups(listOf(displayedGroup))
        // Copy caller-owned collection inputs so mutation cannot change a cache key.
        val routingSnapshot = routing.copy(packages = routing.packages.toSet(),
            directCidrs = routing.directCidrs.toList(), proxyCidrs = routing.proxyCidrs.toList())
        val (input, members) = synchronized(SubscriptionMutationLock.lock) {
            val values = subscriptions.all.filterKeys { it in fields }
                .mapValues { (_, value) -> if (value is Set<*>) value.toSet() else value }
            val exact = Input(sourceUrl, displayed, values,
                profilePreferences.getString("profiles", "").orEmpty(), routingSnapshot, options)
            cached?.let { if (it.input == exact) return it.staged }
            if (!allowRebuild) return null
            cached = null
            val group = SingBoxConfigImporter.decodeGroups(displayed).singleOrNull() ?: return null
            // Do not turn malformed/display-only declarations into usable groups.
            if (SingBoxConfigImporter.encodeGroups(listOf(group)) != displayed) return null
            val ids = group.memberTags.toSet()
            exact to profiles.nativePlanProfileSnapshot().filter { it.identity in ids }
        }
        // Build outside the shared mutation lock. Any later call (even a cache
        // hit) re-reads all fields before returning; a concurrent refresh cannot
        // turn this point-in-time snapshot into publication authority.
        val group = SingBoxConfigImporter.decodeGroups(input.displayed).singleOrNull() ?: return null
        val staged = NativeProviderSourceSnapshot.create(input.sourceUrl, group, input.values,
            members, input.routing, input.options) ?: return null
        synchronized(SubscriptionMutationLock.lock) { cached = Cached(input, staged) }
        return staged
    }
}
