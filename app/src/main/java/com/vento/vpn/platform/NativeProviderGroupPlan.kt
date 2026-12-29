package com.vento.vpn.platform

import com.vento.vpn.core.profile.VpnProfile
import com.vento.vpn.core.protocol.ProtocolSingBoxConfig
import com.vento.vpn.core.protocol.TunnelOptions
import com.vento.vpn.core.routing.AppRoutingSettings
import org.json.JSONArray
import org.json.JSONObject
import java.util.Collections

/**
 * Staging-only builder for a flat provider group. Not a route proof and not
 * used by the VPN service until the live multi-member route witness is ready.
 * Compose *generated* single-member configurations, never raw provider JSON.
 */
internal object NativeProviderGroupPlan {
    enum class Mode(val nativeMode: String) {
        FASTEST("fastest"), FAILOVER("failover"), BALANCER("balancer")
    }

    data class Member(
        val profile: VpnProfile,
        val source: String,
        val runtimePolicy: String?
    )

    sealed interface Plan {
        val source: String
        val groupTag: String
        val mode: Mode
        val membersByTag: Map<String, String>
        val config: String
    }

    private class GeneratedPlan(
        override val source: String,
        override val groupTag: String,
        override val mode: Mode,
        tags: Map<String, String>,
        override val config: String,
        val memberPolicies: List<VpnProxyProofPolicy>
    ) : Plan {
        override val membersByTag: Map<String, String> =
            Collections.unmodifiableMap(LinkedHashMap(tags))
    }

    // Only the private builder can supply the trusted plan. This witness is
    // post-flow diagnostic evidence, not authority to send protected payloads.
    fun openTerminalWitness(plan: Plan, generation: Long): NativeGroupTerminalWitness {
        require(plan is GeneratedPlan) { "Untrusted native group plan" }
        return NativeGroupTerminalWitness(generation, plan.membersByTag) { target ->
            plan.memberPolicies.all { it.allows(target) }
        }
    }

    /** Only static destination eligibility for the isolated, source-pinned
     * TCP probe. Actual member attribution remains a post-flow observation. */
    internal fun allowsStagedProbeTarget(plan: Plan, target: java.net.InetAddress): Boolean =
        plan is GeneratedPlan && plan.memberPolicies.all { it.allows(target) }

    fun create(
        source: String,
        groupTag: String,
        mode: Mode,
        members: List<Member>,
        routing: AppRoutingSettings = AppRoutingSettings(),
        options: TunnelOptions = TunnelOptions(),
        pool: Int = 2
    ): Plan {
        require(source.isNotBlank() && groupTag.isNotBlank())
        require(members.size in 2..32) { "Native group needs 2–32 complete members" }
        require(members.all { it.source == source }) { "Native group source mismatch" }
        require(members.map { it.profile.identity }.distinct().size == members.size) { "Ambiguous group membership" }
        require(members.map { it.runtimePolicy }.distinct().size == 1) { "Mixed provider routing policies" }
        require(!options.multiplex) { "Native group MUX has not been verified" }
        require(mode != Mode.BALANCER || pool in 2..members.size) { "Invalid native balancer pool" }

        val tags = linkedMapOf<String, String>()
        val concrete = JSONArray()
        val policies = mutableListOf<VpnProxyProofPolicy>()
        var skeleton: String? = null
        var root: JSONObject? = null
        for ((index, member) in members.withIndex()) {
            val generated = ProtocolSingBoxConfig.create(
                member.profile, fullRoute = true, appRouting = routing,
                runtimePolicy = member.runtimePolicy, muxEnabled = options.multiplex,
                tlsRecordFragment = options.fragmentTls, tunMtu = options.mtu,
                quicProcessing = if (options.blockUdp443) "reject" else "allow",
                dnsStrategy = options.dnsStrategy
            )
            // Current concrete-member policy rejects unknown detours, non-proxy
            // DNS finals, unknown routes, and group selectors. Do not weaken it.
            policies.add(requireNotNull(vpnProxyProofPolicy(generated)) { "Unprovable group member" })
            val config = JSONObject(generated)
            require((config.optJSONArray("endpoints")?.length() ?: 0) == 0) { "Endpoint groups not verified" }
            val outbounds = config.getJSONArray("outbounds")
            val all = (0 until outbounds.length()).map { outbounds.getJSONObject(it) }
            require(all.size == 2 && all.count { it.optString("tag") == "proxy" } == 1)
            val direct = all.single { it.optString("tag") != "proxy" }
            // Only the generator's plain direct helper (for explicit user CIDRs)
            // can be retained; it must never be selectable as a group member.
            require(direct.length() == 2 && direct.optString("tag") == "direct" &&
                direct.optString("type") == "direct")
            val proxy = all.single { it.optString("tag") == "proxy" }
            require(proxy.optString("type") in setOf("vless", "vmess", "trojan", "shadowsocks",
                "hysteria", "hysteria2", "tuic", "socks", "http"))
            require(proxy.optString("server").isNotBlank() && proxy.optInt("server_port") in 1..65535)
            require(proxy.optString("detour").isBlank() && !proxy.has("outbounds") &&
                !proxy.has("multiplex")) { "Chained or multiplexed group member" }
            require(proxy.optJSONObject("transport")?.optString("type") != "xhttp") { "XHTTP group witness not verified" }
            config.put("outbounds", JSONArray().put(direct))
            val serialized = config.toString()
            if (skeleton == null) {
                skeleton = serialized
                root = config
            } else require(skeleton == serialized) { "Generated member DNS, TUN or route settings differ" }
            val tag = "vento-member-$index"
            tags[tag] = member.profile.identity
            concrete.put(proxy.put("tag", tag))
        }
        val group = JSONObject().put("tag", "proxy").put("type", "urltest")
            .put("outbounds", JSONArray(tags.keys.toList())).put("mode", mode.nativeMode)
            // A fixed Vento health endpoint is only for the test plan. Provider
            // custom URL/interval/strategy must not silently map to this plan.
            .put("url", "https://www.gstatic.com/generate_204").put("interval", "30s")
            .put("idle_timeout", "10m").put("interrupt_exist_connections", false)
        if (mode == Mode.BALANCER) group.put("balancer", JSONObject().put("pool", pool)
            .put("sticky_hash", JSONArray().put("none")))
        val target = checkNotNull(root)
        val assembled = JSONArray().put(group)
        for (i in 0 until concrete.length()) assembled.put(concrete.getJSONObject(i))
        assembled.put(target.getJSONArray("outbounds").getJSONObject(0))
        target.put("outbounds", assembled)
        // The existing single-member proof MUST still reject a dynamic group;
        // it cannot identify the per-flow leaf. This is intentionally staged.
        check(vpnProxyProofPolicy(target.toString()) == null)
        return GeneratedPlan(source, groupTag, mode, tags, target.toString(), policies.toList())
    }
}

