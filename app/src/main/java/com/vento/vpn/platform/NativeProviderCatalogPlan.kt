package com.vento.vpn.platform

import com.vento.vpn.core.profile.NativeUrlTestLeafFidelity
import com.vento.vpn.core.profile.SingBoxConfigImporter
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.isHeader
import com.vento.vpn.core.protocol.ProtocolSingBoxConfig
import com.vento.vpn.core.protocol.TunnelOptions
import com.vento.vpn.core.routing.AppRoutingSettings
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
import java.util.Collections

/**
 * Inert staging plan for an exact, losslessly imported provider group.
 * No engine start, network request, UI activation, or VPN proof. The existing
 * concrete-member proof must continue to reject the assembled group.
 */
internal object NativeProviderCatalogPlan {
    data class Member(val profile: VpnProfile, val sourceKey: String, val runtimePolicy: String?)

    sealed interface Plan {
        val groupTag: String
        val membersByTag: Map<String, String>
        val config: String
    }

    private class GeneratedPlan(
        override val groupTag: String,
        tags: Map<String, String>,
        override val config: String,
        val memberPolicies: List<VpnProxyProofPolicy>
    ) : Plan {
        override val membersByTag: Map<String, String> =
            Collections.unmodifiableMap(LinkedHashMap(tags))
        override fun toString() = "NativeProviderCatalogPlan(memberCount=${membersByTag.size})"
    }

    /** Static target exclusion only; never permission to send before a live
     * source-pinned TUN witness. No group can satisfy the single-member proof.
     */
    fun allowsStagedProbeTarget(plan: Plan, target: InetAddress): Boolean =
        plan is GeneratedPlan && plan.memberPolicies.all { it.allows(target) }

    /** Per-flow post-closure attribution for an exact locally generated plan.
     * Caller must independently establish the live generation and pre-payload
     * route witness. This factory cannot start the engine or create traffic.
     */
    fun openTerminalWitness(plan: Plan, generation: Long): NativeGroupTerminalWitness {
        require(plan is GeneratedPlan)
        return NativeGroupTerminalWitness(generation,plan.membersByTag) { target ->
            allowsStagedProbeTarget(plan,target)
        }
    }

    fun create(
        sourceKey: String,
        group: SingBoxConfigImporter.Group,
        members: List<Member>,
        routing: AppRoutingSettings = AppRoutingSettings(),
        options: TunnelOptions = TunnelOptions()
    ): Plan? = runCatching {
        require(sourceKey.matches(Regex("[0-9a-f]{32}")))
        val declaration = requireNotNull(group.nativeUrlTest)
        // This plan is inert/fixture-only; product availability must not
        // confer or deny the isolated native-plan proof on its own.
        require(group.type == "urltest" && !group.isHeader() &&
            group.tag.isNotBlank() && group.memberTags == declaration.memberIdentities)
        require(group.memberTags.size in 2..32 && members.size == group.memberTags.size)
        require(members.all { it.sourceKey == sourceKey && it.runtimePolicy == null })
        require(!options.multiplex && !options.fragmentTls)
        val byId = members.associateBy { it.profile.identity }
        require(byId.size == members.size && byId.keys == group.memberTags.toSet())

        val tags = linkedMapOf<String, String>()
        val hashes = mutableListOf<String>()
        val policies = mutableListOf<VpnProxyProofPolicy>()
        val concrete = JSONArray()
        var skeleton: String? = null
        var root: JSONObject? = null

        // Source declaration order, never current UI/ping sorting.
        for ((index, identity) in group.memberTags.withIndex()) {
            val member = byId.getValue(identity)
            val generated = ProtocolSingBoxConfig.create(
                member.profile, fullRoute = true, appRouting = routing,
                runtimePolicy = null, muxEnabled = false, tlsRecordFragment = false,
                tunMtu = options.mtu, quicProcessing = if (options.blockUdp443) "reject" else "allow",
                dnsStrategy = options.dnsStrategy
            )
            policies += requireNotNull(vpnProxyProofPolicy(generated))
            val config = JSONObject(generated)
            val proxy = NativeUrlTestLeafFidelity.concrete(config)
            val all = config.getJSONArray("outbounds")
            require(all.length() == 2)
            val direct = (0 until all.length()).map { all.getJSONObject(it) }.single { it.optString("tag") != "proxy" }
            require(direct.length() == 2 && direct.optString("type") == "direct" && direct.optString("tag") == "direct")
            hashes += NativeUrlTestLeafFidelity.fingerprint(proxy)
            val tag = "vento-member-$index"
            tags[tag] = identity
            concrete.put(proxy.put("tag", tag))
            config.put("outbounds", JSONArray().put(direct))
            val serialized = config.toString()
            if (skeleton == null) {
                skeleton = serialized; root = config
            } else require(skeleton == serialized)
        }
        val nativeGroup = requireNotNull(declaration.stagedGroupFor(group.memberTags, hashes, tags.keys.toList()))
        val target = checkNotNull(root)
        val out = JSONArray().put(nativeGroup)
        for (i in 0 until concrete.length()) out.put(concrete.getJSONObject(i))
        out.put(target.getJSONArray("outbounds").getJSONObject(0))
        target.put("outbounds", out)
        val assembled = target.toString()
        // A group remains unprovable by the single-member proof. Do not weaken it.
        check(vpnProxyProofPolicy(assembled) == null)
        GeneratedPlan(group.tag, tags, assembled, policies.toList())
    }.getOrNull()
}
