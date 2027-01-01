package com.vento.vpn.core.profile

import org.json.JSONArray
import org.json.JSONObject
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Imports the supported sing-box outbound subset into Vento's canonical share-link
 * representation. Unsupported outbound types are skipped rather than guessed.
 */
object SingBoxConfigImporter {
    data class Group(
        val tag: String,
        val name: String,
        val type: String,
        val memberTags: List<String>,
        val defaultTag: String?,
        /** Null means all members are internal; explicit empty means all are also standalone. */
        val memberOnlyTags: List<String>? = null,
        val description: String? = null,
        val protocolHint: String? = null,
        val sourceFormat: String? = null,
        val unavailableReason: String? = null,
        val nativeUrlTest: NativeUrlTestDeclaration? = null,
        /** True only for a proven flat, ordered selector over exact source-local leaf identities. */
        val manualSelector: Boolean = false
    )

    data class Result(
        val entries: List<Pair<String, VpnProfile>>,
        val skippedTypes: List<String>,
        val groups: List<Group> = emptyList(),
        val runtimePolicy: String? = null,
        val providerOrder: List<String> = entries.map { it.second.identity }
    )

    fun encodeGroups(groups: List<Group>): String {
        val array = JSONArray()
        groups.forEach { group ->
            val encoded = JSONObject()
                .put("tag", group.tag)
                .put("name", group.name)
                .put("type", group.type)
                .put("members", JSONArray(group.memberTags))
                .put("default", group.defaultTag ?: JSONObject.NULL)
            group.memberOnlyTags?.let { encoded.put("member_only", JSONArray(it)) }
            group.description?.let { encoded.put("description", it) }
            group.protocolHint?.let { encoded.put("protocol_hint", it) }
            group.sourceFormat?.let { encoded.put("source_format", it) }
            group.unavailableReason?.let { encoded.put("unavailable_reason", it) }
            if (group.manualSelector && group.sourceFormat in setOf("JSON", "YAML") &&
                validManualSelector(group.type, group.memberTags, group.defaultTag))
                encoded.put("manual_selector", true)
            if (group.type == "urltest") group.nativeUrlTest?.encodeFor(group.memberTags)
                ?.let { encoded.put("native_urltest", it) }
            array.put(encoded)
        }
        return array.toString()
    }

    fun decodeGroups(encoded: String?): List<Group> {
        if (encoded.isNullOrBlank()) return emptyList()
        return runCatching {
            val array = JSONArray(encoded)
            (0 until array.length()).mapNotNull { index ->
                val item = array.optJSONObject(index) ?: return@mapNotNull null
                val members = item.optJSONArray("members") ?: JSONArray()
                val tags = (0 until members.length()).mapNotNull { members.optString(it).takeIf(String::isNotBlank) }
                val type = item.optString("type")
                if (tags.isEmpty() && type !in setOf("xray-config:header", "xray-config:unsupported", "provider-unavailable", "clash-load-balance")) null else Group(
                    tag = item.optString("tag"),
                    name = item.optString("name"),
                    type = item.optString("type"),
                    memberTags = tags,
                    defaultTag = item.optString("default").takeIf { it.isNotBlank() && it != "null" },
                    memberOnlyTags = item.optJSONArray("member_only")?.let { array ->
                        (0 until array.length()).mapNotNull { array.optString(it).takeIf(String::isNotBlank) }
                    },
                    description = (item.opt("description") as? String)?.takeIf(String::isNotBlank),
                    protocolHint = (item.opt("protocol_hint") as? String)?.takeIf(String::isNotBlank),
                    sourceFormat = (item.opt("source_format") as? String)?.takeIf(String::isNotBlank),
                    unavailableReason = (item.opt("unavailable_reason") as? String)?.takeIf(String::isNotBlank),
                    nativeUrlTest = if (type == "urltest") NativeUrlTestDeclaration.decode(item.optJSONObject("native_urltest"), tags) else null,
                    manualSelector = item.opt("manual_selector") == true &&
                        item.optString("source_format") in setOf("JSON", "YAML") && members.length() == tags.size &&
                        tags.indices.all { members.opt(it) == tags[it] } &&
                        (item.isNull("default") || item.opt("default") is String) &&
                        validManualSelector(type, tags, item.optString("default").takeIf { it.isNotBlank() && it != "null" })
                )
            }
        }.getOrDefault(emptyList())
    }

    // All supported provider display aliases are metadata, not selector policy.
    // Use the same field allowance for exact manual admission and policy fencing.
    private val selectorFields = setOf("type", "tag", "outbounds", "default",
        "description", "serverDescription", "meta", "interrupt_exist_connections") + providerLabelFields

    private fun validManualSelector(type: String, ids: List<String>, default: String?): Boolean =
        type == "selector" && ids.size in 1..64 && ids.all { it.isNotBlank() } &&
            ids.size == ids.toSet().size && (default == null || default in ids)

    fun parse(jsonText: String): Result = parseInternal(jsonText, emptyMap(), null)

    /** Only the Clash importer can supply already-validated URI leaves.
     * An untrusted JSON document cannot create a usable synthetic outbound. */
    internal fun parseClashWithUriLeaves(
        jsonText: String,
        leaves: Map<String, Pair<String, VpnProfile>>,
        manualSelectorTags: Set<String> = emptySet(),
        unavailablePolicyGroupTags: Set<String> = emptySet()
    ): Result = parseInternal(jsonText, leaves, manualSelectorTags, unavailablePolicyGroupTags)

    private fun parseInternal(jsonText: String, uriLeaves: Map<String, Pair<String, VpnProfile>>,
        clashManualSelectorTags: Set<String>?, clashUnavailablePolicyGroupTags: Set<String> = emptySet()): Result {
        val root = try { JSONObject(jsonText) } catch (_: Exception) {
            throw VpnShareLinkParseException("Некорректный sing-box JSON")
        }
        val outbounds = root.optJSONArray("outbounds") ?: JSONArray()
        val endpoints = root.optJSONArray("endpoints") ?: JSONArray()
        if ((0 until outbounds.length()).any { outbounds.optJSONObject(it)?.has("protocol") == true }) {
            return parseXray(root)
        }
        if (outbounds.length() == 0 && endpoints.length() == 0) {
            throw VpnShareLinkParseException("В JSON отсутствуют массивы outbounds/endpoints")
        }
        data class Publication(val token: String, val tag: String?, val entry: Pair<String, VpnProfile>)
        data class UnavailablePublication(val token: String, val tag: String?, val row: Group)
        val entries = LinkedHashMap<String, Pair<String, VpnProfile>>()
        val skipped = linkedSetOf<String>()
        val profileIdentitiesByTag = LinkedHashMap<String, MutableList<String>>()
        val publications = mutableListOf<Publication>()
        val unavailable = mutableListOf<UnavailablePublication>()
        val groups = mutableListOf<Group>()
        val nativeUrlTestSources = linkedMapOf<String, JSONObject>()
        val sourceOutboundsByTag = (0 until outbounds.length()).mapNotNull { i ->
            outbounds.optJSONObject(i)?.let { obj ->
                (obj.opt("tag") as? String)?.takeIf(String::isNotBlank)?.let { it to obj }
            }
        }.groupBy({ it.first }, { it.second })
        val sourceTagCounts = listOf(outbounds, endpoints).flatMap { array ->
            (0 until array.length()).mapNotNull { i ->
                (array.optJSONObject(i)?.opt("tag") as? String)?.takeIf(String::isNotBlank)
            }
        }.groupingBy { it }.eachCount()
        val order = mutableListOf<String>()
        val serviceTags = hashSetOf<String>()
        // The source namespace must not choose a last/first declaration when
        // a provider repeats a tag across outbounds or endpoints.
        val unsupportedTags = sourceTagCounts.filterValues { it != 1 }.keys.toHashSet()
        val unsupportedPolicyGroupTags = hashSetOf<String>()
        val stagedOnlyUrlTestTags = hashSetOf<String>()
        val usedRowTags = (0 until outbounds.length()).mapNotNullTo(hashSetOf()) {
            outbounds.optJSONObject(it)?.optString("tag")?.takeIf(String::isNotBlank)
        }
        fun newRowTag(base: String): String {
            var tag = base
            var suffix = 0
            while (!usedRowTags.add(tag)) tag = "$base:${++suffix}"
            return tag
        }
        fun sourceTag(o: JSONObject): String? = (o.opt("tag") as? String)?.takeIf(String::isNotBlank)
        fun recordEntry(o: JSONObject, entry: Pair<String, VpnProfile>) {
            val profile = entry.second
            entries.putIfAbsent(profile.identity, entry)
            val token = "@publication:${publications.size}"
            val tag = sourceTag(o)
            publications += Publication(token, tag, entry)
            order += token
            tag?.let { profileIdentitiesByTag.getOrPut(it) { mutableListOf() }.add(profile.identity) }
        }
        fun record(o: JSONObject, link: String): Boolean = runCatching { VpnShareLinkParser.parse(link) }.fold({ profile ->
            recordEntry(o, link to profile)
            true
        }, { false })
        fun reject(o: JSONObject, type: String, reason: String = "Параметры не поддерживаются") {
            skipped += type.ifBlank { "unknown" }
            val tag = sourceTag(o)
            tag?.let(unsupportedTags::add)
            val group = unavailableProviderGroup(newRowTag("unavailable:${unavailable.size}"),
                explicitProviderConfigTitle(o) ?: tag ?: explicitProviderConfigTitle(root), type.removePrefix("unsupported:").substringBefore(':'),
                "JSON", providerConfigDescription(o) ?: providerConfigDescription(root), reason)
            val token = providerGroupOrderToken(group.tag)
            unavailable += UnavailablePublication(token, tag, group)
            order += token
        }
        for (i in 0 until outbounds.length()) {
            val outbound = outbounds.optJSONObject(i) ?: continue
            val type = outbound.optString("type").lowercase()
            if (type == "vento:clash-uri-leaf") {
                val tag = sourceTag(outbound)
                val entry = tag?.let(uriLeaves::get)
                if (tag == null || entry == null || sourceTagCounts[tag] != 1) reject(outbound, "uri")
                else recordEntry(outbound, entry)
                continue
            }
            if (type in setOf("selector", "urltest", "fallback", "clash-load-balance")) {
                val rawMembers = outbound.optJSONArray("outbounds")
                val members = rawMembers?.strings().orEmpty()
                val rawTag = sourceTag(outbound)
                val malformedTag = outbound.has("tag") && (rawTag == null || sourceTagCounts[rawTag] != 1)
                // Keep each ambiguous publication separately visible. No reference
                // to its original source tag can resolve to this synthetic row.
                val tag = if (malformedTag) newRowTag("unavailable-group:${i + 1}")
                    else rawTag ?: newRowTag("$type-${i + 1}")
                if (malformedTag) {
                    unsupportedPolicyGroupTags += tag
                    unsupportedTags += tag
                }
                // JSONObject.optString coerces integers, booleans and objects
                // to strings. Keep the row for display, but never allow such
                // malformed references to select a real matching proxy tag.
                val malformedMembers = rawMembers == null || rawMembers.length() != members.size ||
                    members.indices.any { rawMembers.opt(it) !is String || rawMembers.opt(it) != members[it] }
                if (malformedMembers) {
                    unsupportedPolicyGroupTags += tag
                    unsupportedTags += tag
                }
                order += providerGroupOrderToken(tag)
                // Never reinterpret an explicit, unsupported selector policy
                // as a Vento AUTO race. Also fence enclosing groups that
                // reference this row, whilst keeping the original inventory.
                if (type == "selector") {
                    val rawDefault = outbound.opt("default")
                    val badDefault = outbound.has("default") &&
                        (rawDefault !is String || rawDefault !in members)
                    val badInterrupt = outbound.has("interrupt_exist_connections") &&
                        outbound.opt("interrupt_exist_connections") != false
                    val unknownPolicy = outbound.keys().asSequence().any { it !in selectorFields }
                    if (badDefault || badInterrupt || unknownPolicy) {
                        unsupportedPolicyGroupTags += tag
                        unsupportedTags += tag
                    }
                }
                if (tag in clashUnavailablePolicyGroupTags) {
                    unsupportedPolicyGroupTags += tag
                    unsupportedTags += tag
                }
                if (type == "urltest") {
                    // Preserve exact metadata for isolated native staging, but
                    // never run a non-equivalent single-member AUTO in product.
                    // Enclosing/flattened groups cannot bypass this rejection.
                    if (!NativeUrlTestDeclaration.permitsSingleWinnerPolicy(outbound)) {
                        stagedOnlyUrlTestTags += tag
                        unsupportedTags += tag
                    }
                    if (sourceTagCounts[tag] == 1 && outbound.opt("tag") == tag)
                        nativeUrlTestSources[tag] = outbound
                }
                val publicationTag = rawTag ?: tag
                groups += Group(tag, meaningfulProviderLabel(explicitProviderConfigTitle(outbound), publicationTag,
                    providerNameHintFromDescription(providerConfigDescription(outbound))) ?: publicationTag,
                    type, members, outbound.optString("default").takeIf(String::isNotBlank),
                    description = providerConfigDescription(outbound), sourceFormat = "JSON")
                continue
            }
            if (type in setOf("direct", "block", "dns")) {
                sourceTag(outbound)?.let(serviceTags::add); continue
            }
            if (outbound.optString("detour").isNotBlank()) {
                reject(outbound, "$type:chain", "Цепочка прокси не поддерживается"); continue
            }
            if (type == "wireguard") {
                val configs = runCatching { legacyWireGuardOutboundToConfigs(outbound) }.getOrNull().orEmpty()
                val accepted = configs.map { record(outbound, it) }.count { it }
                if (accepted == 0) reject(outbound, type)
                continue
            }
            if (type == "socks" && outbound.optJSONObject("tls")?.optBoolean("enabled", false) == true) {
                reject(outbound, "$type-tls"); continue
            }
            if (type == "http" && outbound.has("tls")) {
                val proxyTls = outbound.optJSONObject("tls")
                if (proxyTls == null || proxyTls.opt("enabled") !is Boolean ||
                    (proxyTls.optBoolean("enabled") && !supportedHttpsConnect(outbound, proxyTls))) {
                    reject(outbound, "http-tls"); continue
                }
            }
            if (type !in setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2", "tuic", "socks", "http")) {
                reject(outbound, type); continue
            }
            val link = runCatching { toShareLink(outbound, type)?.let {
                attachProviderDescription(it, providerConfigDescription(outbound) ?: providerConfigDescription(root))
            } }.getOrNull()
            if (link == null || !record(outbound, link)) reject(outbound, type)
        }
        for (i in 0 until endpoints.length()) {
            val endpoint = endpoints.optJSONObject(i) ?: continue
            if (!endpoint.optString("type").equals("wireguard", true)) {
                reject(endpoint, "endpoint:" + endpoint.optString("type").ifBlank { "unknown" }); continue
            }
            val peers = endpoint.optJSONArray("peers")
            if (peers != null && (0 until peers.length()).any { index ->
                    peers.optJSONObject(index)?.optJSONArray("reserved")?.length()?.let { it > 0 } == true
                }) skipped += "wireguard:reserved"
            val configs = runCatching { wireGuardEndpointToConfigs(endpoint) }.getOrNull().orEmpty()
            val accepted = configs.map { record(endpoint, it) }.count { it }
            if (accepted == 0) reject(endpoint, "wireguard")
        }
        val byTag = groups.associateBy { it.tag }
        data class Expansion(val ids: List<String>, val visited: Set<String>, val incomplete: Boolean)
        fun expand(tags: List<String>, preferDefault: Boolean = false, ordered: Boolean = false): Expansion {
            // Track the active path separately from visited tags: a repeated leaf is
            // valid. Legacy selector presentation still deduplicates cycles, but
            // an ordered fallback cannot faithfully execute a cyclic policy.
            data class Frame(val tag: String, val leave: Boolean = false)
            val pending = java.util.ArrayDeque<Frame>()
            tags.asReversed().forEach { pending.push(Frame(it)) }
            val visited = linkedSetOf<String>()
            val active = hashSetOf<String>()
            val ids = linkedSetOf<String>()
            var incomplete = false
            while (pending.isNotEmpty()) {
                val (tag, leave) = pending.pop()
                if (leave) { active.remove(tag); continue }
                if (tag in active) { if (ordered) incomplete = true; continue }
                if (!visited.add(tag)) continue
                // A service member (direct/block/dns) is a real provider policy,
                // not an optional missing leaf. Dropping it would reinterpret the
                // group as proxy-only AUTO. Never resolve display-generated tags
                // either: only unique original source declarations are references.
                if (tag in unsupportedTags || tag in serviceTags || sourceTagCounts[tag] != 1) incomplete = true
                val direct = profileIdentitiesByTag[tag]
                if (direct != null) {
                    if (ordered && direct.distinct().size != 1) incomplete = true
                    ids.addAll(direct)
                    if (preferDefault) break
                    continue
                }
                val nested = byTag[tag]
                if (nested == null) {
                    if (ordered || tag !in serviceTags) incomplete = true
                    continue
                }
                if (nested.type == "clash-load-balance" || (ordered && nested.type != "fallback")) incomplete = true
                active.add(tag)
                pending.push(Frame(tag, leave = true))
                nested.memberTags.asReversed().forEach { pending.push(Frame(it)) }
                if (preferDefault) nested.defaultTag?.takeIf { it in nested.memberTags }?.let { pending.push(Frame(it)) }
            }
            return Expansion(ids.toList(), visited, incomplete)
        }
        val expansions = groups.associate { it.tag to expand(it.memberTags, ordered = it.type == "fallback") }
        val hiddenTags = expansions.values.flatMapTo(hashSetOf()) { it.visited }
        val independent = publications.filter { it.tag == null || it.tag !in hiddenTags }
        val independentIds = independent.mapTo(hashSetOf()) { it.entry.second.identity }
        val groupTagCounts = groups.groupingBy { it.tag }.eachCount()
        val catalogOnly = NativeUrlTestLeafFidelity.catalogOnly(root)
        val leafProofCache = hashMapOf<String, String?>()
        val resolvedGroups = groups.map { group ->
            val expanded = expansions.getValue(group.tag)
            val unsupportedSelector = group.tag in unsupportedPolicyGroupTags
            val stagedOnly = group.tag in stagedOnlyUrlTestTags
            val missing = expanded.incomplete || expanded.ids.isEmpty() || group.type == "clash-load-balance" || unsupportedSelector
            if (missing || stagedOnly) skipped += "proxy-group-unsupported"
            // Only a flat, exact, unique source-member mapping can carry native
            // metadata. Flattened nested/aliased rows still retain legacy presentation.
            val nativeUrlTest = nativeUrlTestSources[group.tag]?.let { source ->
                val raw = source.optJSONArray("outbounds")
                val tags = group.memberTags
                if (missing || group.type != "urltest" || groupTagCounts[group.tag] != 1 || raw == null ||
                    raw.length() != tags.size || tags.size != tags.toSet().size ||
                    tags.indices.any { raw.opt(it) != tags[it] } ||
                    tags.any { it in byTag || it in unsupportedTags || it in serviceTags ||
                        sourceTagCounts[it] != 1 || profileIdentitiesByTag[it]?.size != 1 }) null
                else {
                    val ids = tags.map { profileIdentitiesByTag.getValue(it).single() }
                    if (ids != expanded.ids) null else NativeUrlTestDeclaration.fromSource(source, ids)?.let { declaration ->
                        // Root policy and all original leaf fields must be proven, not
                        // inferred from a successfully parsed link or its label.
                        val proofs = if (catalogOnly && ids.size in 2..32) tags.zip(ids).map { (tag, id) ->
                            if (!leafProofCache.containsKey(tag)) {
                                val leaf = sourceOutboundsByTag[tag]?.singleOrNull()
                                val profile = entries[id]?.second
                                leafProofCache[tag] = if (leaf != null && profile != null)
                                    NativeUrlTestLeafFidelity.proveLeaf(leaf, profile) else null
                            }
                            leafProofCache[tag]
                        }.takeIf { it.all { hash -> hash != null } }?.filterNotNull() else null
                        declaration.withLeafProofs(proofs)
                    }
                }
            }
            val manualSelector = if (missing || group.type != "selector" || groupTagCounts[group.tag] != 1 ||
                sourceTagCounts[group.tag] != 1 || (clashManualSelectorTags != null && group.tag !in clashManualSelectorTags)) false
            else {
                val source = sourceOutboundsByTag[group.tag]?.singleOrNull()
                val raw = source?.optJSONArray("outbounds")
                val tags = group.memberTags
                // Do not infer a manual selector from a flattened nested group, a
                // duplicate identity/name, service alias, or an unmodelled policy.
                val rawDefault = source?.opt("default")
                val hasValidDefault = source != null && (!source.has("default") ||
                    (rawDefault is String && rawDefault in tags))
                val interruptSafe = source != null && (!source.has("interrupt_exist_connections") ||
                    source.opt("interrupt_exist_connections") == false)
                source != null && source.opt("tag") == group.tag && source.keys().asSequence().all { it in selectorFields } &&
                    raw != null && raw.length() == tags.size && tags.size in 1..64 && tags.size == tags.toSet().size &&
                    tags.indices.all { raw.opt(it) == tags[it] } && hasValidDefault && interruptSafe &&
                    tags.none { it in byTag || it in unsupportedTags || it in serviceTags ||
                        sourceTagCounts[it] != 1 || profileIdentitiesByTag[it]?.size != 1 } &&
                    tags.map { profileIdentitiesByTag.getValue(it).single() } == expanded.ids &&
                    expanded.ids.size == tags.size
            }
            group.copy(type = when {
                    missing -> "provider-unavailable"
                    group.type == "fallback" -> "fallback:ordered"
                    else -> group.type
                },
                memberTags = expanded.ids, memberOnlyTags = expanded.ids.filterNot { it in independentIds },
                defaultTag = when {
                    missing || stagedOnly -> null
                    group.type == "fallback" -> expanded.ids.firstOrNull()
                    else -> group.defaultTag?.takeIf { it in group.memberTags }
                        ?.let { expand(listOf(it), true).ids.firstOrNull() }
                },
                unavailableReason = when {
                    unsupportedSelector -> "Параметры выбора группы не поддерживаются"
                    missing -> "Неполный или неподдерживаемый состав группы"
                    stagedOnly -> "Режим группы требует точной работы ядра"
                    else -> null
                },
                nativeUrlTest = nativeUrlTest, manualSelector = manualSelector)
        }.toMutableList()
        // A provider can publish two standalone labels for exactly the same
        // connection (including aliases beside a referenced group member).
        // Keep both rows while persisting one physical connection identity.
        val byIdentity = independent.groupBy { it.entry.second.identity }
        val tokenMap = hashMapOf<String, String>()
        byIdentity.forEach { (id, items) ->
            val unique = items.distinctBy { it.entry.second.name to it.entry.second.description }
            entries[id] = unique.first().entry
            if (unique.size == 1) tokenMap[unique.first().token] = id else unique.forEachIndexed { index, publication ->
                val profile = publication.entry.second
                val tag = newRowTag("alias:${resolvedGroups.size}:$index")
                resolvedGroups += Group(tag, profile.name, "uri-alias:single", listOf(id), id, description = profile.description,
                    sourceFormat = "JSON")
                tokenMap[publication.token] = providerGroupOrderToken(tag)
            }
        }
        unavailable.filter { it.tag == null || it.tag !in hiddenTags }.forEach { publication ->
            resolvedGroups += publication.row
            tokenMap[publication.token] = publication.token
        }
        val groupTokens = resolvedGroups.mapTo(hashSetOf()) { providerGroupOrderToken(it.tag) }
        val visibleOrder = order.mapNotNull { token -> tokenMap[token] ?: token.takeIf { it in groupTokens } }.distinct()
        return Result(entries.values.toList(), skipped.toList(), resolvedGroups, providerOrder = visibleOrder)
    }

    /** Standard legacy sing-box WireGuard outbound maps losslessly onto the
     * existing validated endpoint model. Unsupported extensions stay disabled. */
    private fun legacyWireGuardOutboundToConfigs(outbound: JSONObject): List<String> {
        if (outbound.has("peers") || outbound.has("system_interface") || outbound.has("reserved")) return emptyList()
        val addresses = outbound.optJSONArray("local_address") ?: return emptyList()
        val peer = JSONObject().put("address", outbound.optString("server"))
            .put("port", outbound.optInt("server_port")).put("public_key", outbound.optString("peer_public_key"))
            .put("allowed_ips", outbound.optJSONArray("allowed_ips") ?: JSONArray(listOf("0.0.0.0/0", "::/0")))
        outbound.optString("pre_shared_key").takeIf(String::isNotBlank)?.let { peer.put("pre_shared_key", it) }
        val endpoint = JSONObject(outbound.toString()).put("address", addresses).put("peers", JSONArray().put(peer))
        return wireGuardEndpointToConfigs(endpoint)
    }

    /**
     * Imports legacy Xray-core JSON profiles. Xray stores protocol settings under
     * protocol/settings/streamSettings and balancer membership under routing.balancers.
     */
    private fun parseXray(root: JSONObject): Result {
        val outbounds = root.optJSONArray("outbounds")
            ?: throw VpnShareLinkParseException("В Xray JSON отсутствует массив outbounds")
        val entries = LinkedHashMap<String, Pair<String, VpnProfile>>()
        val identityByTag = LinkedHashMap<String, MutableList<String>>()
        val skipped = linkedSetOf<String>()
        fun exactTag(o: JSONObject): String? =
            (o.opt("tag") as? String)?.takeIf(String::isNotBlank)
        fun exactSelectors(o: JSONObject): List<String> =
            o.optJSONArray("selector")?.let { array ->
                (0 until array.length()).mapNotNull { (array.opt(it) as? String)?.takeIf(String::isNotBlank) }
            }.orEmpty()
        val sourceCounts = (0 until outbounds.length()).mapNotNull {
            outbounds.optJSONObject(it)?.let(::exactTag)
        }.groupingBy { it }.eachCount()
        val unsupportedTags = sourceCounts.filterValues { it != 1 }.keys.toMutableSet()
        val rejectedRows = mutableListOf<Pair<String?, Group>>()
        var containsChain = false
        val routing = root.optJSONObject("routing")
        val balancers = routing?.optJSONArray("balancers") ?: JSONArray()
        val documentTitle = explicitProviderConfigTitle(root) ?: providerNameHintFromDescription(providerConfigDescription(root))
        val isDocument = documentTitle != null || root.has("inbounds") || root.has("routing") || root.has("dns")
        val selectors = (0 until balancers.length()).flatMap { index ->
            balancers.optJSONObject(index)?.let(::exactSelectors).orEmpty()
        }
        val balancerTagCounts = (0 until balancers.length()).mapNotNull {
            balancers.optJSONObject(it)?.let(::exactTag)
        }.groupingBy { it }.eachCount()
        val usedBalancerTags = balancerTagCounts.keys.toMutableSet()
        fun newBalancerRowTag(index: Int): String {
            val base = "xray-balancer-row:$index"
            var tag = base
            var suffix = 0
            while (!usedBalancerTags.add(tag)) tag = "$base:${++suffix}"
            return tag
        }

        for (i in 0 until outbounds.length()) {
            val outbound = outbounds.optJSONObject(i) ?: continue
            val protocol = outbound.optString("protocol").lowercase()
            val sourceTag = exactTag(outbound)
            // Generated display names are not valid source references.
            val tag = sourceTag ?: outbound.optString("tag").takeIf { it.isNotBlank() && it != "null" } ?: "$protocol-${i + 1}"
            if (protocol in setOf("freedom", "blackhole", "dns", "loopback")) {
                sourceTag?.let(unsupportedTags::add)
                continue
            }
            fun reject(category: String, reason: String = "Параметры не поддерживаются") {
                skipped += category
                sourceTag?.let(unsupportedTags::add)
                rejectedRows += sourceTag to unavailableProviderGroup("xray-unavailable:$i", explicitProviderConfigTitle(outbound) ?: tag,
                    protocol, "JSON", providerConfigDescription(outbound) ?: providerConfigDescription(root), reason)
            }
            if (outbound.optJSONObject("proxySettings")?.optString("tag").orEmpty().isNotBlank() ||
                outbound.optJSONObject("streamSettings")?.optJSONObject("sockopt")?.optString("dialerProxy").orEmpty().isNotBlank()) {
                containsChain = true
                reject("$protocol:chain", "Цепочка прокси не поддерживается"); continue
            }
            if (protocol in setOf("socks", "http") &&
                outbound.optJSONObject("streamSettings")?.optString("security").orEmpty().lowercase() in setOf("tls", "reality")
            ) {
                reject("$protocol-tls")
                continue
            }
            if (protocol !in setOf("vless", "hysteria", "vmess", "trojan", "shadowsocks", "socks", "http")) {
                reject(protocol.ifBlank { "unknown" })
                continue
            }
            val isGroupMember = sourceTag != null && selectors.any { prefix -> sourceTag.startsWith(prefix) }
            val label = explicitProviderConfigTitle(outbound)
                ?: if (isGenericProxyLabel(tag) && !isGroupMember && documentTitle != null) documentTitle else tag
            val description = providerConfigDescription(outbound) ?: providerConfigDescription(root)
            val links = runCatching {
                xrayOutboundToShareLinks(outbound, protocol, label).map { attachProviderDescription(it, description) }
            }.getOrNull().orEmpty()
            if (links.isEmpty()) {
                reject(protocol)
                continue
            }
            var accepted = 0
            links.forEachIndexed { linkIndex, link ->
                runCatching { VpnShareLinkParser.parse(link) }
                    .onSuccess { profile ->
                        entries[profile.identity] = link to profile
                        sourceTag?.let { identityByTag.getOrPut(it) { mutableListOf() }.add(profile.identity) }
                        accepted++
                    }
                    .onFailure { skipped += protocol }
            }
            if (accepted != links.size) reject(protocol, "Неполный состав записи")
        }

        val profileName = documentTitle
        val groups = mutableListOf<Group>()
        for (i in 0 until balancers.length()) {
            val balancer = balancers.optJSONObject(i) ?: continue
            val selectors = exactSelectors(balancer)
            val selectorArray = balancer.optJSONArray("selector")
            val malformedSelector = selectorArray == null || selectors.isEmpty() || selectors.size != selectorArray.length()
            // Xray selectors are tag prefixes; a selector "proxy" includes
            // proxy, proxy-2 and proxy-hy-1, but not unrelated/direct outbounds.
            val selectedTags = identityByTag.keys.filter { tag ->
                selectors.any { selector -> tag.startsWith(selector) }
            }
            val members = selectedTags.flatMap { tag -> identityByTag[tag].orEmpty() }.distinct()
            val strategy = balancer.optJSONObject("strategy")?.optString("type").orEmpty()
            val sourceBalancerTag = exactTag(balancer)
            val ambiguousBalancer = sourceBalancerTag == null || balancerTagCounts[sourceBalancerTag] != 1
            val balancerTag = if (ambiguousBalancer) newBalancerRowTag(i) else sourceBalancerTag!!
            val fallback = (balancer.opt("fallbackTag") as? String)?.takeIf(String::isNotBlank)
            val exactFallback = fallback?.let { tag ->
                identityByTag[tag]?.singleOrNull()?.takeIf {
                    sourceCounts[tag] == 1 && tag !in unsupportedTags && it in members
                }
            }
            // A fallback outside the candidate set (including direct/blocked)
            // cannot be silently transformed into an automatic first peer.
            val invalidFallback = balancer.has("fallbackTag") && balancer.opt("fallbackTag") != "" && exactFallback == null
            val unsupported = ambiguousBalancer || malformedSelector || invalidFallback || members.isEmpty() ||
                unsupportedTags.any { t -> selectors.any { prefix -> t.startsWith(prefix) } } ||
                strategy.lowercase() !in setOf("", "leastping")
            val explicitGroupName = explicitProviderConfigTitle(balancer)
            val displayName = explicitGroupName ?: when {
                profileName != null && balancers.length() == 1 -> profileName
                profileName != null -> "$profileName · ${sourceBalancerTag ?: "balancer-${i + 1}"}"
                else -> sourceBalancerTag ?: "balancer-${i + 1}"
            }
            groups += Group(
                tag = balancerTag,
                name = displayName,
                // Vento can probe candidates; it cannot yet execute an Xray
                // load/latency routing policy with multiple internal balancers.
                // Keep the publication but never silently launch an unrelated node.
                type = if (unsupported) "xray-config:unsupported" else "xray-balancer:${strategy.ifBlank { "default" }}",
                memberTags = members,
                defaultTag = if (unsupported) null else exactFallback,
                description = providerConfigDescription(balancer)
            )
        }
        // A named provider document is one virtual server, regardless of how
        // many low-level outbounds it contains. The full Xray routing graph is
        // not equivalent to a flat list of independently selectable proxies.
        if (isDocument && documentTitle != null && entries.size == 1 && groups.isEmpty()) {
            val entry = entries.values.single()
            entries[entry.second.identity] = renameImportedEntry(entry, documentTitle)
        }
        val visibleGroups = when {
            isSectionHeaderTitle(documentTitle) -> listOf(Group(
                tag = "config-header", name = documentTitle!!, type = "xray-config:header",
                memberTags = emptyList(), defaultTag = null, memberOnlyTags = entries.keys.toList(),
                description = providerConfigDescription(root)
            ))
            // Distinct balancers in an unnamed document are actual published
            // groups, not one fabricated AUTO. Keep declarations in their order.
            documentTitle == null && groups.isNotEmpty() -> groups + rejectedRows.filter { (tag, _) -> tag == null || selectors.none { tag.startsWith(it) } }.map { it.second }
            documentTitle != null && entries.isEmpty() -> listOf(unavailableProviderGroup("config", documentTitle,
                rejectedRows.firstOrNull()?.second?.protocolHint, "JSON", providerConfigDescription(root)))
            isDocument && (documentTitle != null || entries.size > 1) && entries.isNotEmpty() -> {
                val all = entries.keys.toList()
                val explicit = groups.flatMap { it.memberTags }.distinct()
                val candidates = if (groups.isNotEmpty()) explicit else all
                val unsupported = containsChain || groups.size > 1 || groups.any { it.type == "xray-config:unsupported" } ||
                    (groups.isEmpty() && rejectedRows.isNotEmpty())
                val fallback = groups.firstNotNullOfOrNull { it.defaultTag?.takeIf { id -> id in candidates } }
                    ?: candidates.firstOrNull()
                val automatic = groups.isNotEmpty() || root.has("observatory") || root.has("burstObservatory") ||
                    (candidates.size > 1 && isAutomaticDocumentTitle(documentTitle))
                val title = documentTitle ?: groups.firstOrNull()?.name
                    ?: if (automatic) "AUTO" else entries.values.first().second.name
                val existing = groups.singleOrNull()
                listOf(Group(
                    tag = existing?.tag ?: "config",
                    name = title,
                    type = if (unsupported) "xray-config:unsupported" else existing?.type ?: when {
                        automatic -> "xray-config:auto"
                        candidates.size == 1 -> "xray-config:single"
                        else -> "xray-config:multi"
                    },
                    memberTags = candidates,
                    defaultTag = if (unsupported) null else fallback,
                    memberOnlyTags = all.takeIf { it != candidates },
                    description = providerConfigDescription(root) ?: existing?.description
                ))
            }
            else -> groups + rejectedRows.map { it.second }
        }
        if (visibleGroups.any { it.type == "xray-config:unsupported" }) skipped += "proxy-group-unsupported"
        val policy = XrayRuntimePolicy.parse(root)
        skipped += policy.skipped
        val runtimePolicy = JSONObject()
            .put("dns", policy.dns)
            .put("route_rules", policy.routeRules)
            .put("route_rule_sets", policy.ruleSets)
            .put("warnings", JSONArray(policy.skipped))
            .toString()
            .takeIf { policy.dns.length() > 0 || policy.routeRules.length() > 0 }
        return Result(entries.values.toList(), skipped.toList(), visibleGroups, runtimePolicy,
            visibleGroups.map { providerGroupOrderToken(it.tag) } + entries.keys)
    }

    /**
     * Xray permits several destinations and users inside one outbound. Expand them
     * into individual profiles so one outbound cannot silently hide its extra nodes.
     */
    private fun xrayOutboundToShareLinks(o: JSONObject, protocol: String, tag: String): List<String> {
        val settings = o.optJSONObject("settings") ?: JSONObject()
        val variants = mutableListOf<JSONObject>()
        when (protocol) {
            "vless", "vmess" -> {
                val servers = settings.optJSONArray("vnext") ?: if (settings.has("address") && settings.has("id")) {
                    JSONArray().put(JSONObject().put("address", settings.optString("address"))
                        .put("port", settings.optInt("port"))
                        .put("users", JSONArray().put(settings)))
                } else return emptyList()
                for (serverIndex in 0 until servers.length()) {
                    val server = servers.optJSONObject(serverIndex) ?: continue
                    val users = server.optJSONArray("users") ?: continue
                    for (userIndex in 0 until users.length()) {
                        val user = users.optJSONObject(userIndex) ?: continue
                        val cloned = JSONObject(o.toString())
                        val clonedSettings = cloned.optJSONObject("settings") ?: continue
                        val clonedServer = JSONObject(server.toString())
                            .put("users", JSONArray().put(JSONObject(user.toString())))
                        clonedSettings.put("vnext", JSONArray().put(clonedServer))
                        val suffix = if (servers.length() == 1 && users.length() == 1) "" else "-${serverIndex + 1}-${userIndex + 1}"
                        cloned.put("tag", tag + suffix)
                        variants += cloned
                    }
                }
            }
            "trojan", "shadowsocks", "socks", "http" -> {
                val servers = settings.optJSONArray("servers")
                    ?: if (settings.has("address")) JSONArray().put(settings) else return emptyList()
                for (index in 0 until servers.length()) {
                    val server = servers.optJSONObject(index) ?: continue
                    val cloned = JSONObject(o.toString())
                    (cloned.optJSONObject("settings") ?: continue)
                        .put("servers", JSONArray().put(JSONObject(server.toString())))
                    cloned.put("tag", if (servers.length() == 1) tag else "$tag-${index + 1}")
                    variants += cloned
                }
            }
            else -> variants += JSONObject(o.toString())
        }
        return variants.mapNotNull { variant ->
            xrayOutboundToShareLink(variant, protocol, variant.optString("tag").ifBlank { tag })
        }
    }


    private fun xrayOutboundToShareLink(o: JSONObject, protocol: String, tag: String): String? {
        val settings = o.optJSONObject("settings") ?: JSONObject()
        val stream = o.optJSONObject("streamSettings") ?: JSONObject()
        val security = stream.optString("security").lowercase()
        val tls = stream.optJSONObject("tlsSettings") ?: JSONObject()
        val reality = stream.optJSONObject("realitySettings") ?: JSONObject()
        val params = linkedMapOf<String, String>()
        val server: String
        val port: Int

        when (protocol) {
            "vless", "vmess" -> {
                val vnext = settings.optJSONArray("vnext")?.optJSONObject(0) ?: return null
                server = vnext.optString("address").takeIf(String::isNotBlank) ?: return null
                port = vnext.optInt("port").takeIf { it in 1..65535 } ?: return null
                val user = vnext.optJSONArray("users")?.optJSONObject(0) ?: return null
                val id = user.optString("id").takeIf(String::isNotBlank) ?: return null
                if (protocol == "vless") {
                    if (user.optString("encryption").ifBlank { "none" } != "none") return null
                    params["encryption"] = "none"
                    user.optString("flow").takeIf(String::isNotBlank)?.let { params["flow"] = it }
                    if (security == "reality") {
                        params["security"] = "reality"
                        reality.optString("publicKey").ifBlank { reality.optString("password") }.takeIf(String::isNotBlank)?.let { params["pbk"] = it }
                        reality.optString("shortId").takeIf(String::isNotBlank)?.let { params["sid"] = it }
                        reality.optString("spiderX").takeIf(String::isNotBlank)?.let { params["spx"] = it }
                        reality.optString("serverName").takeIf(String::isNotBlank)?.let { params["sni"] = it }
                        reality.optString("fingerprint").takeIf(String::isNotBlank)?.let { params["fp"] = it }
                    } else if (security == "tls") {
                        params["security"] = "tls"
                        tls.optString("serverName").takeIf(String::isNotBlank)?.let { params["sni"] = it }
                        tls.optString("fingerprint").takeIf(String::isNotBlank)?.let { params["fp"] = it }
                        tls.optJSONArray("alpn")?.strings()?.takeIf { it.isNotEmpty() }?.let { params["alpn"] = it.joinToString(",") }
                        if (tls.optBoolean("allowInsecure", false)) params["insecure"] = "1"
                    } else params["security"] = "none"
                    val network = stream.optString("network").ifBlank { "tcp" }.lowercase()
                    params["type"] = if (network == "raw") "tcp" else network
                    when (network) {
                        "ws" -> stream.optJSONObject("wsSettings")?.let { ws ->
                            ws.optString("path").takeIf(String::isNotBlank)?.let { params["path"] = it }
                            ws.optString("host").ifBlank { ws.optJSONObject("headers")?.optString("Host").orEmpty() }.takeIf(String::isNotBlank)?.let { params["host"] = it }
                        }
                        "grpc" -> stream.optJSONObject("grpcSettings")?.optString("serviceName")?.takeIf(String::isNotBlank)?.let { params["serviceName"] = it }
                        "http", "h2" -> stream.optJSONObject("httpSettings")?.let { http ->
                            http.optString("path").takeIf(String::isNotBlank)?.let { params["path"] = it }
                            http.optJSONArray("host")?.optString(0)?.takeIf(String::isNotBlank)?.let { params["host"] = it }
                        }
                        "httpupgrade" -> stream.optJSONObject("httpupgradeSettings")?.let { upgrade ->
                            upgrade.optString("path").takeIf(String::isNotBlank)?.let { params["path"] = it }
                            upgrade.optString("host").takeIf(String::isNotBlank)?.let { params["host"] = it }
                        }
                        "xhttp", "splithttp" -> (stream.optJSONObject("xhttpSettings")
                            ?: stream.optJSONObject("splithttpSettings"))?.let { xhttp ->
                            xhttp.optString("host").takeIf(String::isNotBlank)?.let { params["host"] = it }
                            xhttp.optString("path").takeIf(String::isNotBlank)?.let { params["path"] = it }
                            xhttp.optString("mode").takeIf(String::isNotBlank)?.let { params["mode"] = it }
                            xhttp.opt("extra")?.takeIf { it != JSONObject.NULL }?.let { params["extra"] = if (it is JSONObject || it is JSONArray) it.toString() else it.toString() }
                        }
                    }
                    return "vless://${enc(id)}@${uriHost(server)}:${port}?${query(params)}#${enc(if (isGenericProxyLabel(tag)) server else tag)}"
                }
                val network = stream.optString("network").ifBlank { "tcp" }.lowercase()
                    .let { if (it == "raw") "tcp" else if (it == "http" || it == "h2") "h2" else it }
                val vmess = JSONObject().put("v", "2").put("ps", if (isGenericProxyLabel(tag)) server else tag).put("add", server)
                    .put("port", port).put("id", id).put("aid", user.optInt("alterId", 0))
                    .put("scy", user.optString("security", "auto"))
                    .put("net", network)
                    .put("tls", if (security == "tls" || security == "reality") "tls" else "")
                if (security == "tls") {
                    tls.optString("serverName").takeIf(String::isNotBlank)?.let { vmess.put("sni", it) }
                    tls.optString("fingerprint").takeIf(String::isNotBlank)?.let { vmess.put("fp", it) }
                    tls.optJSONArray("alpn")?.strings()?.takeIf { it.isNotEmpty() }?.let { vmess.put("alpn", it.joinToString(",")) }
                }
                when (network) {
                    "ws" -> stream.optJSONObject("wsSettings")?.let { ws ->
                        ws.optString("path").takeIf(String::isNotBlank)?.let { vmess.put("path", it) }
                        ws.optJSONObject("headers")?.optString("Host")?.takeIf(String::isNotBlank)?.let { vmess.put("host", it) }
                    }
                    "grpc" -> stream.optJSONObject("grpcSettings")?.optString("serviceName")
                        ?.takeIf(String::isNotBlank)?.let { vmess.put("serviceName", it) }
                    "h2" -> stream.optJSONObject("httpSettings")?.let { http ->
                        http.optString("path").takeIf(String::isNotBlank)?.let { vmess.put("path", it) }
                        http.optJSONArray("host")?.optString(0)?.takeIf(String::isNotBlank)?.let { vmess.put("host", it) }
                    }
                }
                return "vmess://" + Base64.getEncoder().withoutPadding().encodeToString(vmess.toString().toByteArray(StandardCharsets.UTF_8))
            }
            "socks", "http" -> {
                val serverEntry = settings.optJSONArray("servers")?.optJSONObject(0) ?: return null
                server = serverEntry.optString("address").takeIf(String::isNotBlank) ?: return null
                port = serverEntry.optInt("port").takeIf { it in 1..65535 } ?: return null
                val user = serverEntry.optJSONArray("users")?.optJSONObject(0)
                val username = user?.optString("user").orEmpty()
                val password = user?.optString("pass").orEmpty()
                val auth = if (username.isNotBlank() || password.isNotBlank()) {
                    "${enc(username)}:${enc(password)}@"
                } else ""
                val scheme = if (protocol == "socks") "socks5" else "http"
                return "${scheme}://${auth}${uriHost(server)}:${port}#${enc(if (isGenericProxyLabel(tag)) server else tag)}"
            }
            "hysteria" -> {
                server = settings.optString("address").takeIf(String::isNotBlank) ?: return null
                port = settings.optInt("port").takeIf { it in 1..65535 } ?: return null
                val hysteria = stream.optJSONObject("hysteriaSettings") ?: JSONObject()
                val auth = hysteria.optString("auth").ifBlank { settings.optString("auth") }
                if (auth.isBlank()) return null
                if (settings.optInt("version", hysteria.optInt("version", 1)) >= 2) {
                    val udpObfs = stream.optJSONObject("finalmask")?.optJSONArray("udp")?.optJSONObject(0)
                    val obfsSettings = udpObfs?.optJSONObject("settings")
                    val password = obfsSettings?.optString("password").orEmpty()
                    if (udpObfs?.optString("type") == "salamander" && password.isNotBlank()) {
                        params["obfs"] = "salamander"
                        params["obfs-password"] = password
                    }
                    stream.optJSONObject("tlsSettings")?.let { tlsSettings ->
                        tlsSettings.optString("serverName").takeIf(String::isNotBlank)?.let { params["sni"] = it }
                        tlsSettings.optJSONArray("alpn")?.strings()?.takeIf { it.isNotEmpty() }?.let { params["alpn"] = it.joinToString(",") }
                        if (tlsSettings.optBoolean("allowInsecure", false)) params["insecure"] = "1"
                    }
                    return "hysteria2://${enc(auth)}@${uriHost(server)}:${port}?${query(params)}#${enc(if (isGenericProxyLabel(tag)) server else tag)}"
                }
                // Xray forks may encode Hysteria+ as a v1 finalmask UDP xplus layer.
                val udpObfs = stream.optJSONObject("finalmask")?.optJSONArray("udp")?.optJSONObject(0)
                if (udpObfs?.optString("type").equals("xplus", ignoreCase = true)) {
                    val obfsPassword = udpObfs?.optJSONObject("settings")?.optString("password")
                        ?.takeIf(String::isNotBlank)
                    if (obfsPassword != null) {
                        params["obfs"] = "xplus"
                        params["obfsParam"] = obfsPassword
                    }
                }
                stream.optJSONObject("tlsSettings")?.optString("serverName")?.takeIf(String::isNotBlank)?.let { params["sni"] = it }
                return "hysteria://${enc(auth)}@${uriHost(server)}:${port}?${query(params)}#${enc(if (isGenericProxyLabel(tag)) server else tag)}"
            }
            "trojan" -> {
                val serverEntry = settings.optJSONArray("servers")?.optJSONObject(0) ?: return null
                server = serverEntry.optString("address").takeIf(String::isNotBlank) ?: return null
                port = serverEntry.optInt("port").takeIf { it in 1..65535 } ?: return null
                val password = serverEntry.optString("password").takeIf(String::isNotBlank) ?: return null
                if (security == "tls") {
                    tls.optString("serverName").takeIf(String::isNotBlank)?.let { params["sni"] = it }
                    tls.optString("fingerprint").takeIf(String::isNotBlank)?.let { params["fp"] = it }
                    tls.optJSONArray("alpn")?.strings()?.takeIf { it.isNotEmpty() }?.let { params["alpn"] = it.joinToString(",") }
                    if (tls.optBoolean("allowInsecure", false)) params["allowInsecure"] = "1"
                } else if (security != "" && security != "none") return null
                val network = stream.optString("network").ifBlank { "tcp" }.lowercase()
                    .let { if (it == "raw") "tcp" else if (it == "h2") "http" else it }
                if (network !in setOf("tcp", "ws", "grpc", "httpupgrade", "http")) return null
                params["type"] = network
                when (network) {
                    "ws" -> stream.optJSONObject("wsSettings")?.let { ws ->
                        ws.optString("path").takeIf(String::isNotBlank)?.let { params["path"] = it }
                        ws.optString("host").ifBlank { ws.optJSONObject("headers")?.optString("Host").orEmpty() }.takeIf(String::isNotBlank)?.let { params["host"] = it }
                    }
                    "grpc" -> stream.optJSONObject("grpcSettings")?.optString("serviceName")
                        ?.takeIf(String::isNotBlank)?.let { params["serviceName"] = it }
                    "http" -> stream.optJSONObject("httpSettings")?.let { http ->
                        http.optString("path").takeIf(String::isNotBlank)?.let { params["path"] = it }
                        http.optJSONArray("host")?.optString(0)?.takeIf(String::isNotBlank)?.let { params["host"] = it }
                    }
                    "httpupgrade" -> stream.optJSONObject("httpupgradeSettings")?.let { upgrade ->
                        upgrade.optString("path").takeIf(String::isNotBlank)?.let { params["path"] = it }
                        upgrade.optString("host").takeIf(String::isNotBlank)?.let { params["host"] = it }
                    }
                }
                return "trojan://${enc(password)}@${uriHost(server)}:$port?${query(params)}#${enc(if (isGenericProxyLabel(tag)) server else tag)}"
            }
            "shadowsocks" -> {
                val serverEntry = settings.optJSONArray("servers")?.optJSONObject(0) ?: return null
                server = serverEntry.optString("address").takeIf(String::isNotBlank) ?: return null
                port = serverEntry.optInt("port").takeIf { it in 1..65535 } ?: return null
                val method = serverEntry.optString("method").takeIf(String::isNotBlank) ?: return null
                val password = serverEntry.optString("password").takeIf(String::isNotBlank) ?: return null
                val user = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString("$method:$password".toByteArray(StandardCharsets.UTF_8))
                serverEntry.optString("plugin").takeIf(String::isNotBlank)?.let { plugin ->
                    params["plugin"] = listOf(plugin, serverEntry.optString("plugin_opts"))
                        .filter(String::isNotBlank).joinToString(";")
                }
                return "ss://$user@${uriHost(server)}:$port?${query(params)}#${enc(if (isGenericProxyLabel(tag)) server else tag)}"
            }
            else -> return null
        }
    }

    /** Converts each sing-box WireGuard peer into an independent validated profile. */
    private fun wireGuardEndpointToConfigs(endpoint: JSONObject): List<String> {
        val privateKey = endpoint.optString("private_key").takeIf(String::isNotBlank) ?: return emptyList()
        val addresses = endpoint.optJSONArray("address")?.strings().orEmpty()
        if (addresses.isEmpty()) return emptyList()
        val peers = endpoint.optJSONArray("peers") ?: return emptyList()
        val baseName = meaningfulProviderLabel(providerConfigTitle(endpoint), endpoint.optString("tag"))
        val awgKeys = listOf("jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4",
            "i1", "i2", "i3", "i4", "i5", "header_protection_key",
            "content_padding_addition", "rekey_after_time", "rekey_timeout",
            "reject_after_time", "keepalive_timeout", "max_handshake_attempts",
            "random_trailers", "disable_cookies", "id", "ip", "ib")
        return (0 until peers.length()).mapNotNull { peerIndex ->
            val peer = peers.optJSONObject(peerIndex) ?: return@mapNotNull null
            if (peer.optJSONArray("reserved")?.length()?.let { it > 0 } == true) return@mapNotNull null
            val host = peer.optString("address").takeIf(String::isNotBlank) ?: return@mapNotNull null
            val port = peer.optInt("port").takeIf { it in 1..65535 } ?: return@mapNotNull null
            val publicKey = peer.optString("public_key").takeIf(String::isNotBlank) ?: return@mapNotNull null
            val allowedIps = peer.optJSONArray("allowed_ips")?.strings().orEmpty()
            if (allowedIps.isEmpty()) return@mapNotNull null
            val peerLabel = bestProviderLabel(host, providerConfigTitle(peer), baseName)
            val name = if (peers.length() == 1) peerLabel else "$peerLabel · ${peerIndex + 1}"
            buildList {
                add("# " + name)
                add("[Interface]")
                add("PrivateKey = " + privateKey)
                add("Address = " + addresses.joinToString(", "))
                endpoint.optJSONArray("dns")?.strings()?.takeIf { it.isNotEmpty() }?.let { add("DNS = " + it.joinToString(", ")) }
                endpoint.optInt("mtu").takeIf { it in 576..9000 }?.let { add("MTU = " + it) }
                awgKeys.forEach { key ->
                    endpoint.opt(key)?.takeIf { it != JSONObject.NULL }?.let { add(key + " = " + it) }
                }
                add("[Peer]")
                add("PublicKey = " + publicKey)
                peer.optString("pre_shared_key").takeIf(String::isNotBlank)?.let { add("PresharedKey = " + it) }
                add("Endpoint = " + (if (host.contains(":")) "[" + host + "]" else host) + ":" + port)
                add("AllowedIPs = " + allowedIps.joinToString(", "))
                peer.opt("persistent_keepalive_interval")?.takeIf { it != JSONObject.NULL }
                    ?.let { add("PersistentKeepalive = " + it) }
            }.joinToString("\n")
        }
    }

    // Accept only HTTPS CONNECT settings that survive the persisted share-link round trip.
    // Unknown TLS, custom CA/pin, SNI disabling, transport, dialer and CONNECT headers/path
    // are not silently discarded. Certificate verification is mandatory.
    private fun supportedHttpsConnect(outbound: JSONObject, tls: JSONObject): Boolean {
        val fields = setOf("type", "tag", "server", "server_port", "username", "password", "tls",
            "meta", "serverDescription", "description") + providerLabelFields
        if (outbound.keys().asSequence().any { it !in fields }) return false
        if (tls.keys().asSequence().any { it !in setOf("enabled", "server_name", "insecure", "alpn") }) return false
        if (tls.has("insecure") && tls.opt("insecure") != false) return false
        if (tls.has("server_name") && tls.opt("server_name") !is String) return false
        val alpn = tls.opt("alpn")
        return when (alpn) {
            null -> true
            is String -> alpn == "http/1.1"
            is JSONArray -> alpn.length() == 0 || (alpn.length() == 1 && alpn.opt(0) == "http/1.1")
            else -> false
        }
    }

    private fun toShareLink(o: JSONObject, type: String): String? {
        val host = o.optString("server").takeIf(String::isNotBlank) ?: return null
        val serverPorts = o.optJSONArray("server_ports")
        val firstHoppingPort = serverPorts?.optString(0)?.substringBefore(':')?.toIntOrNull()
        val port = o.optInt("server_port").takeIf { it in 1..65535 }
            ?: firstHoppingPort?.takeIf { it in 1..65535 }
            ?: return null
        val name = bestProviderLabel(host, providerConfigTitle(o), o.optString("tag"))
        val tls = o.optJSONObject("tls")
        val reality = tls?.optJSONObject("reality")
        val realityEnabled = reality?.optBoolean("enabled", false) == true
        val sni = tls?.optString("server_name").orEmpty()
        val fp = tls?.optJSONObject("utls")?.optString("fingerprint").orEmpty()
        val insecure = tls?.optBoolean("insecure", false) == true
        val transport = o.optJSONObject("transport")
        val network = transport?.optString("type").orEmpty()
        val path = transport?.optString("path").orEmpty()
        val headers = transport?.optJSONObject("headers")
        val hostHeader = headers?.optString("Host").orEmpty().ifBlank {
            transport?.optJSONArray("host")?.optString(0).orEmpty()
        }
        val service = transport?.optString("service_name").orEmpty()
        val mode = transport?.optString("mode").orEmpty()
        val extra = transport?.opt("extra")?.takeIf { it != JSONObject.NULL }?.let {
            if (it is JSONObject || it is JSONArray) it.toString() else it.toString()
        }.orEmpty()
        val alpn = tls?.optJSONArray("alpn")?.strings()?.joinToString(",").orEmpty()
        val params = linkedMapOf<String, String>()
        if (sni.isNotBlank()) params["sni"] = sni
        if (fp.isNotBlank()) params["fp"] = fp
        if (alpn.isNotBlank()) params["alpn"] = alpn
        if (insecure) params["insecure"] = "1"
        if (realityEnabled) {
            params["security"] = "reality"
            reality?.optString("public_key")?.takeIf(String::isNotBlank)?.let { params["pbk"] = it }
            reality?.optString("short_id")?.takeIf(String::isNotBlank)?.let { params["sid"] = it }
        }
        if (network.isNotBlank()) params["type"] = network
        if (path.isNotBlank()) params["path"] = path
        if (hostHeader.isNotBlank()) params["host"] = hostHeader
        if (service.isNotBlank()) params["serviceName"] = service
        if (mode.isNotBlank()) params["mode"] = mode
        if (extra.isNotBlank()) params["extra"] = extra
        return when (type) {
            "vless" -> {
                val id = o.optString("uuid").takeIf(String::isNotBlank) ?: return null
                val security = when {
                    realityEnabled -> "reality"
                    tls?.optBoolean("enabled", false) == true -> "tls"
                    else -> "none"
                }
                params["security"] = security
                val flow = o.optString("flow")
                if (flow.isNotBlank()) params["flow"] = flow
                "vless://$id@${uriHost(host)}:$port?${query(params)}#${enc(name)}"
            }
            "vmess" -> {
                val id = o.optString("uuid").takeIf(String::isNotBlank) ?: return null
                val json = JSONObject().put("v", "2").put("ps", name).put("add", host)
                    .put("port", port).put("id", id).put("aid", o.optInt("alter_id", 0))
                    .put("scy", o.optString("security", "auto"))
                    .put("net", network.ifBlank { "tcp" })
                    .put("tls", if (tls?.optBoolean("enabled", false) == true) "tls" else "")
                if (sni.isNotBlank()) json.put("sni", sni)
                if (fp.isNotBlank()) json.put("fp", fp)
                if (path.isNotBlank()) json.put("path", path)
                if (hostHeader.isNotBlank()) json.put("host", hostHeader)
                if (service.isNotBlank()) json.put("serviceName", service)
                if (alpn.isNotBlank()) json.put("alpn", alpn)
                "vmess://" + Base64.getEncoder().withoutPadding().encodeToString(json.toString().toByteArray(StandardCharsets.UTF_8))
            }
            "trojan" -> {
                val password = o.optString("password").takeIf(String::isNotBlank) ?: return null
                "trojan://${enc(password)}@${uriHost(host)}:$port?${query(params)}#${enc(name)}"
            }
            "shadowsocks" -> {
                val method = o.optString("method").takeIf(String::isNotBlank) ?: return null
                val password = o.optString("password").takeIf(String::isNotBlank) ?: return null
                val user = Base64.getEncoder().withoutPadding()
                    .encodeToString("$method:$password".toByteArray(StandardCharsets.UTF_8))
                o.optString("plugin").takeIf(String::isNotBlank)?.let { plugin ->
                    params["plugin"] = listOf(plugin, o.optString("plugin_opts"))
                        .filter(String::isNotBlank).joinToString(";")
                }
                "ss://$user@${uriHost(host)}:$port${if (params.isEmpty()) "" else "?${query(params)}"}#${enc(name)}"
            }
            "hysteria" -> {
                val auth = o.optString("auth_str").ifBlank { o.optString("auth") }
                if (auth.isBlank()) return null
                if (o.has("up_mbps")) params["upmbps"] = o.optString("up_mbps")
                if (o.has("down_mbps")) params["downmbps"] = o.optString("down_mbps")
                val obfs = o.optJSONObject("obfs")
                if (obfs != null) {
                    params["obfs"] = obfs.optString("type")
                    params["obfsParam"] = obfs.optString("password")
                }
                "hysteria://${enc(auth)}@${uriHost(host)}:$port?${query(params)}#${enc(name)}"
            }
            "hysteria2" -> {
                val password = o.optString("password").takeIf(String::isNotBlank) ?: return null
                val obfs = o.optJSONObject("obfs")
                if (obfs != null) {
                    params["obfs"] = obfs.optString("type")
                    params["obfs-password"] = obfs.optString("password")
                }
                if (serverPorts != null && serverPorts.length() > 0) {
                    val linkPorts = (0 until serverPorts.length()).mapNotNull { index ->
                        val range = serverPorts.optString(index).trim()
                        val parts = range.split(':', limit = 2)
                        val low = parts[0].toIntOrNull() ?: return@mapNotNull null
                        val high = parts.getOrNull(1)?.toIntOrNull() ?: low
                        if (low !in 1..65535 || high !in low..65535) return@mapNotNull null
                        if (low == high) low.toString() else "$low-$high"
                    }
                    if (linkPorts.isEmpty()) return null
                    params["mport"] = linkPorts.joinToString(",")
                }
                o.optString("hop_interval").takeIf(String::isNotBlank)?.let { params["hop_interval"] = it }
                "hysteria2://${enc(password)}@${uriHost(host)}:$port?${query(params)}#${enc(name)}"
            }
            "socks" -> {
                val username = o.optString("username")
                val password = o.optString("password")
                val auth = if (username.isNotBlank() || password.isNotBlank()) {
                    "${enc(username)}:${enc(password)}@"
                } else ""
                "socks5://${auth}${uriHost(host)}:${port}#${enc(name)}"
            }
            "http" -> {
                val username = o.optString("username")
                val password = o.optString("password")
                val auth = if (username.isNotBlank() || password.isNotBlank()) {
                    "${enc(username)}:${enc(password)}@"
                } else ""
                if (tls?.optBoolean("enabled", false) == true) {
                    if (!supportedHttpsConnect(o, tls)) return null
                    val proxyParams = linkedMapOf<String, String>()
                    tls.optString("server_name").takeIf(String::isNotBlank)?.let { proxyParams["sni"] = it }
                    val declaredAlpn = tls.opt("alpn")
                    if (declaredAlpn == "http/1.1" || (declaredAlpn is JSONArray && declaredAlpn.length() == 1))
                        proxyParams["alpn"] = "http/1.1"
                    val suffix = if (proxyParams.isEmpty()) "" else "?" + query(proxyParams)
                    "https-proxy://${auth}${uriHost(host)}:$port$suffix#${enc(name)}"
                } else "http://${auth}${uriHost(host)}:${port}#${enc(name)}"
            }
            "tuic" -> {
                val uuid = o.optString("uuid").takeIf(String::isNotBlank) ?: return null
                val password = o.optString("password").takeIf(String::isNotBlank) ?: return null
                params["congestion_control"] = o.optString("congestion_control", "bbr")
                params["udp_relay_mode"] = o.optString("udp_relay_mode", "native")
                "tuic://${enc(uuid)}:${enc(password)}@${uriHost(host)}:$port?${query(params)}#${enc(name)}"
            }
            else -> null
        }
    }

    private fun JSONArray.strings(): List<String> =
        (0 until length()).mapNotNull { optString(it).takeIf(String::isNotBlank) }

    private fun uriHost(host: String) = if (':' in host && !host.startsWith("[")) "[$host]" else host

    private fun enc(value: String): String = URLEncoder.encode(value, StandardCharsets.UTF_8.name())
        .replace("+", "%20")

    private fun query(values: Map<String, String>): String =
        values.filterValues(String::isNotBlank).entries.joinToString("&") { "${enc(it.key)}=${enc(it.value)}" }
}
