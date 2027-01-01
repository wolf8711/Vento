package com.vento.vpn.core.profile

import org.json.JSONArray
import org.json.JSONObject
import java.net.URI

/**
 * Loss-aware metadata for the exact sing-box-lx urltest subset understood here.
 * This is not a runtime config or permission to execute a provider health URL.
 * Unknown/ambiguous declarations are not upgraded to native execution candidates.
 */
class NativeUrlTestDeclaration private constructor(
    private val canonicalOptions: String,
    val memberIdentities: List<String>,
    private val leafProofs: List<String>? = null
) {
    internal fun encodeFor(members: List<String>): JSONObject? =
        if (members == memberIdentities) JSONObject()
            .put("version", 1)
            .put("members", JSONArray(memberIdentities))
            .put("options", JSONObject(canonicalOptions))
            .apply { leafProofs?.let { put("leaf_proofs", JSONArray(it)) } }
        else null

    internal fun withLeafProofs(proofs: List<String>?): NativeUrlTestDeclaration =
        NativeUrlTestDeclaration(canonicalOptions, memberIdentities, proofs?.takeIf {
            it.size == memberIdentities.size && it.all { hash -> hash.matches(Regex("[0-9a-f]{64}")) }
        }?.toList())

    internal fun stagedGroupFor(identities: List<String>, fingerprints: List<String>, tags: List<String>): JSONObject? {
        if (identities != memberIdentities || leafProofs == null || fingerprints != leafProofs ||
            tags.size != identities.size || tags.toSet().size != tags.size) return null
        // Preserve the exact declared options, including absence and explicit false.
        // This is an inert plan: no provider URL is executed here.
        return JSONObject(canonicalOptions).put("type", "urltest").put("tag", "proxy")
            .put("outbounds", JSONArray(tags))
    }

    /** Vento's production AUTO establishes one verified winner, not a native
     * per-flow balancer, ordered failover, or forced interruption. This check
     * is deliberately narrower than metadata/staging admission. */
    private val exactNativeRuntime = JSONObject(canonicalOptions).let { options ->
        (options.has("mode") && options.opt("mode") != "fastest") ||
            options.has("balancer") || options.opt("interrupt_exist_connections") == true
    }
    internal fun requiresExactNativeRuntime(): Boolean = exactNativeRuntime

    override fun equals(other: Any?) = other is NativeUrlTestDeclaration &&
        canonicalOptions == other.canonicalOptions && memberIdentities == other.memberIdentities && leafProofs == other.leafProofs
    override fun hashCode() = 31 * (31 * canonicalOptions.hashCode() + memberIdentities.hashCode()) + (leafProofs?.hashCode() ?: 0)
    override fun toString() = "NativeUrlTestDeclaration(memberCount=${memberIdentities.size})"

    companion object {
        private val optionKeys = setOf("mode", "url", "interval", "tolerance", "idle_timeout",
            "interrupt_exist_connections", "balancer")
        private val labelKeys = providerLabelFields.toSet() + setOf("description", "serverDescription", "meta")
        private val modeNames = setOf("fastest", "failover", "balancer", "least_test", "round_robin")
        private val stickyKeys = setOf("process", "domain", "source_ip", "dest_ip", "dest_port", "none")
        private val duration = Regex("(?:[0-9]{1,9}(?:\\.[0-9]{1,9})?(?:ns|us|µs|ms|s|m|h))+")

        // The metadata accepts an explicit, bounded subset; it does not invent defaults.
        internal fun fromSource(source: JSONObject, identities: List<String>): NativeUrlTestDeclaration? =
            runCatching {
                require(source.opt("type") == "urltest")
                require(source.keys().asSequence().all { it in optionKeys || it in labelKeys || it in setOf("type","tag","outbounds") })
                val options = JSONObject()
                optionKeys.forEach { key -> if (source.has(key)) options.put(key, source.get(key)) }
                validated(options, identities)
            }.getOrNull()

        /** Validate policy fields independently of the yet unresolved leaf
         * inventory; unknown/malformed options cannot authorize an AUTO race. */
        internal fun permitsSingleWinnerPolicy(source: JSONObject): Boolean =
            fromSource(source, listOf("policy-validation"))?.requiresExactNativeRuntime() == false

        internal fun decode(source: JSONObject?, identities: List<String>): NativeUrlTestDeclaration? =
            runCatching {
                requireNotNull(source)
                require(source.opt("version") == 1)
                require(source.keys().asSequence().all { it in setOf("version", "members", "options", "leaf_proofs") })
                require(strictStrings(source.getJSONArray("members")) == identities)
                validated(source.getJSONObject("options"), identities).withLeafProofs(
                    source.optJSONArray("leaf_proofs")?.let(::strictStrings))
            }.getOrNull()

        private fun strictStrings(array: JSONArray): List<String> {
            require(array.length() in 1..10000)
            return (0 until array.length()).map { index ->
                (array.get(index) as? String)?.takeIf { it.isNotBlank() } ?: error("Invalid text member")
            }
        }

        private fun uint(value: Any, maximum: Int, minimum: Int = 0): Int {
            require(value is Int || value is Long)
            val converted = (value as Number).toLong()
            require(converted in minimum.toLong()..maximum.toLong())
            return converted.toInt()
        }

        private fun validated(options: JSONObject, ids: List<String>): NativeUrlTestDeclaration {
            require(ids.size in 1..10000 && ids.all { it.isNotBlank() } && ids.toSet().size == ids.size)
            require(options.keys().asSequence().all { it in optionKeys })
            val out = JSONObject()
            val mode = if (options.has("mode")) {
                (options.get("mode") as? String)?.also { require(it in modeNames) } ?: error("Invalid mode")
            } else null
            mode?.let { out.put("mode", it) }
            if (options.has("url")) {
                val url = options.get("url") as? String ?: error("Invalid URL")
                require(url.length in 1..1024 && url.none { it.isISOControl() })
                val uri = URI(url)
                require(uri.scheme.equals("https", true) && uri.host != null && uri.userInfo == null &&
                    uri.rawQuery == null && uri.rawFragment == null && (uri.port == -1 || uri.port in 1..65535))
                out.put("url", url)
            }
            listOf("interval", "idle_timeout").forEach { key ->
                if (options.has(key)) {
                    val value = options.get(key) as? String ?: error("Invalid duration")
                    require(value.length in 1..64 && (value == "0" || duration.matches(value)))
                    out.put(key, value)
                }
            }
            if (options.has("tolerance")) {
                val value = options.get("tolerance")
                if (value == false) out.put("tolerance", false)
                else out.put("tolerance", uint(value, 65535))
            }
            if (options.has("interrupt_exist_connections")) {
                val value = options.get("interrupt_exist_connections")
                require(value is Boolean)
                out.put("interrupt_exist_connections", value)
            }
            if (options.has("balancer")) {
                require(mode in setOf("balancer", "round_robin"))
                val raw = options.getJSONObject("balancer")
                require(raw.keys().asSequence().all { it in setOf("pool","pool_tolerance","sticky_hash") })
                val balancer = JSONObject()
                if (raw.has("pool")) balancer.put("pool", uint(raw.get("pool"), 10000, 1))
                if (raw.has("pool_tolerance")) balancer.put("pool_tolerance", uint(raw.get("pool_tolerance"), 65535))
                if (raw.has("sticky_hash")) {
                    val sticky = strictStrings(raw.getJSONArray("sticky_hash"))
                    require(sticky.size <= stickyKeys.size && sticky.toSet().size == sticky.size &&
                        sticky.all { it in stickyKeys } && ("none" !in sticky || sticky.size == 1))
                    balancer.put("sticky_hash", JSONArray(sticky))
                }
                out.put("balancer", balancer)
            }
            return NativeUrlTestDeclaration(out.toString(), ids.toList())
        }
    }
}
