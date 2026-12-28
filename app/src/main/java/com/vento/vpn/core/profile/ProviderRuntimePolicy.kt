package com.vento.vpn.core.profile

import org.json.JSONArray
import org.json.JSONObject

/**
 * Document-local policy binding. Shared endpoint identity is not proof that
 * two provider documents have the same DNS/routing policy. A conflicting
 * duplicate cannot be represented by the current identity-only profile store.
 */
internal object ProviderRuntimePolicy {
    private const val INDEX = "profile_policy_index"
    private const val DOCUMENTS = "profile_policy_documents"

    fun attach(merged: String?, byIdentity: Map<String, Set<String?>>): String? {
        if (byIdentity.values.all { it == setOf(null) }) return merged
        val root = JSONObject(merged ?: "{}")
        val documents = JSONArray()
        val documentIndex = linkedMapOf<String, Int>()
        val index = JSONObject()
        byIdentity.forEach { (identity, policies) ->
            val code = if (policies.size != 1) -1 else {
                val policy = policies.single()
                if (policy == null) 0 else documentIndex.getOrPut(policy) {
                    documents.put(JSONObject(policy))
                    documents.length()
                }
            }
            index.put(identity, code)
        }
        root.put(INDEX, index).put(DOCUMENTS, documents)
        return root.toString()
    }

    fun forIdentity(raw: String?, identity: String, legacyIdentity: String?): String? {
        if (raw.isNullOrBlank()) return null
        val root = JSONObject(raw)
        if (!root.has(INDEX)) return raw
        val index = root.getJSONObject(INDEX)
        val key = if (index.has(identity)) identity else legacyIdentity?.takeIf(index::has)
            ?: error("Политика сервера отсутствует в документе подписки. Обновите подписку.")
        val code = index.getInt(key)
        check(code >= 0) { "Одинаковый сервер имеет разные правила в документах подписки." }
        if (code == 0) return null
        return root.getJSONArray(DOCUMENTS).getJSONObject(code - 1).toString()
    }

    /** Choose the exact requested source, including its explicit absence of policy.
     * With no requested source, only a unanimous policy is safe to infer. */
    fun resolve(source: String?, memberships: Map<String, String?>): String? {
        if (source != null) {
            check(memberships.containsKey(source)) { "Сервер отсутствует в выбранной подписке. Обновите список." }
            return memberships[source]
        }
        val policies = memberships.values.toSet()
        check(policies.size <= 1) { "Сервер есть в нескольких подписках с разными правилами. Выберите его в нужной подписке." }
        return policies.singleOrNull()
    }
}
