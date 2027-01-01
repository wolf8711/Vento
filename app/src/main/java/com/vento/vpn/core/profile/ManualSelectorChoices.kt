package com.vento.vpn.core.profile

import org.json.JSONObject

/**
 * Per-source explicit selector decisions. The stored keys and values are
 * digests, not provider labels, endpoints or share-link credentials.
 * A retired decision remains pending even if the old member comes back.
 * Provider defaults are deliberately not persisted as user decisions.
 */
internal class ManualSelectorChoices private constructor(
    private val choices: Map<String, String>,
    val corrupted: Boolean = false
) {
    sealed interface Decision {
        data object Unchosen : Decision
        data object Pending : Decision
        data class Chosen(val identity: String) : Decision
    }

    /** Never resolve aliases or migrated identities for an explicit choice. */
    fun decision(
        tag: String,
        groups: List<SingBoxConfigImporter.Group>,
        sourceIds: Set<String>
    ): Decision {
        if (corrupted) return Decision.Pending
        val digest = choices[tagDigest(tag)] ?: return Decision.Unchosen
        if (digest.isEmpty()) return Decision.Pending
        val group = exactManualSelector(tag, groups, sourceIds) ?: return Decision.Pending
        val matching = group.memberTags.filter { memberDigest(it) == digest }
        return matching.singleOrNull()?.let { Decision.Chosen(it) } ?: Decision.Pending
    }

    /** Only explicit confirmation of a current, fully represented member can clear pending. */
    fun choose(
        tag: String,
        identity: String,
        groups: List<SingBoxConfigImporter.Group>,
        sourceIds: Set<String>
    ): ManualSelectorChoices? {
        if (corrupted) return null
        val group = exactManualSelector(tag, groups, sourceIds) ?: return null
        if (identity !in group.memberTags) return null
        val key = tagDigest(tag)
        if (key !in choices && choices.size >= MAX_CHOICES) return null
        return ManualSelectorChoices(choices + (key to memberDigest(identity)))
    }

    /** Reconcile under the same lock and commit as the incoming source catalog. */
    fun reconcile(
        groups: List<SingBoxConfigImporter.Group>,
        sourceIds: Set<String>
    ): ManualSelectorChoices {
        if (corrupted || choices.isEmpty()) return this
        val uniqueGroups = groups.groupBy { tagDigest(it.tag) }
        val next = choices.mapValues { (key, selected) ->
            if (selected.isEmpty()) "" else {
                val group = uniqueGroups[key]?.singleOrNull()
                val current = group?.takeIf { validManualSelectorMembers(it, sourceIds) }
                if (current != null && current.memberTags.count { memberDigest(it) == selected } == 1) selected else ""
            }
        }
        return ManualSelectorChoices(next)
    }

    /** Corrupt storage is preserved by refresh; it must not be reset into an implicit default. */
    fun encode(): String? = if (corrupted) null else JSONObject(choices).toString()

    companion object {
        private const val MAX_CHOICES = 2048
        private val hex = Regex("[0-9a-f]{64}")
        private fun tagDigest(tag: String) = sha256ProfileHex("selector-tag:" + tag)
        private fun memberDigest(id: String) = sha256ProfileHex("selector-member:" + id)

        fun decode(encoded: Any?): ManualSelectorChoices {
            if (encoded == null) return ManualSelectorChoices(emptyMap())
            if (encoded !is String || encoded.length > MAX_CHOICES * 140 + 2)
                return ManualSelectorChoices(emptyMap(), corrupted = true)
            return runCatching {
                val json = JSONObject(encoded)
                require(json.length() <= MAX_CHOICES)
                val values = linkedMapOf<String, String>()
                for (key in json.keys()) {
                    val value = json.opt(key)
                    require(hex.matches(key) && value is String && (value.isEmpty() || hex.matches(value)))
                    values[key] = value
                }
                ManualSelectorChoices(values)
            }.getOrElse { ManualSelectorChoices(emptyMap(), corrupted = true) }
        }
    }
}

internal fun exactManualSelector(
    tag: String,
    groups: List<SingBoxConfigImporter.Group>,
    sourceIds: Set<String>
): SingBoxConfigImporter.Group? =
    groups.filter { it.tag == tag }.singleOrNull()?.takeIf { validManualSelectorMembers(it, sourceIds) }

private fun validManualSelectorMembers(group: SingBoxConfigImporter.Group, sourceIds: Set<String>): Boolean =
    group.manualSelector && group.type == "selector" && group.sourceFormat in setOf("JSON", "YAML") &&
        group.tag.isNotBlank() && !group.isHeader() && !group.isUnavailable() &&
        group.memberTags.size in 1..64 && group.memberTags.distinct().size == group.memberTags.size &&
        group.memberTags.all { it.isNotBlank() && it in sourceIds } &&
        (group.defaultTag == null || group.defaultTag in group.memberTags)

/** An absent key remains absent; malformed values are retained, not silently reset. */
internal fun reconcileStoredManualSelectorChoices(
    previous: Any?,
    groups: List<SingBoxConfigImporter.Group>,
    sourceIds: Set<String>
): String? = if (previous == null) null else ManualSelectorChoices.decode(previous)
    .reconcile(groups, sourceIds).encode()
