package com.vento.vpn.platform

import com.vento.vpn.core.profile.NativeUrlTestLeafFidelity
import com.vento.vpn.core.profile.SingBoxConfigImporter
import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.profile.isAutomatic
import com.vento.vpn.core.protocol.ProtocolSingBoxConfig
import com.vento.vpn.core.protocol.TunnelOptions
import com.vento.vpn.core.routing.AppRoutingSettings
import org.json.JSONArray
import org.json.JSONObject

/**
 * Inert staging plan for an exact, losslessly imported provider group.
 * No engine start, network request, UI activation, or VPN proof. The existing
 * concrete-member proof must continue to reject the assembled group.
 */
internal object NativeProviderCatalogPlan {
    data class Member(val profile: VpnProfile, val sourceKey: String, val runtimePolicy: String?)

    class Plan internal constructor(
        val groupTag: String,
        val membersByTag: Map<String, String>,
        val config: String
    ) {
        override fun toString() = "NativeProviderCatalogPlan(memberCount=${membersByTag.size})"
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
        require(group.type == "urltest" && group.isAutomatic() &&
            group.tag.isNotBlank() && group.memberTags == declaration.memberIdentities)
        require(group.memberTags.size in 2..32 && members.size == group.memberTags.size)
        require(members.all { it.sourceKey == sourceKey && it.runtimePolicy == null })
        require(!options.multiplex && !options.fragmentTls)
        val byId = members.associateBy { it.profile.identity }
        require(byId.size == members.size && byId.keys == group.memberTags.toSet())

        val tags = linkedMapOf<String, String>()
        val hashes = mutableListOf<String>()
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
            require(vpnProxyProofPolicy(generated) != null)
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
        Plan(group.tag, tags.toMap(), assembled)
    }.getOrNull()
}
