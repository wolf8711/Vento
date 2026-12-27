package com.vento.vpn.core.protocol

import com.vento.vpn.core.profile.VpnProfile
import org.json.JSONArray
import org.json.JSONObject

/** A list of sing-box nodes for exchange, without subscription URLs or runtime routing rules. */
internal fun exportProfileJson(profiles: List<VpnProfile>): String {
    require(profiles.isNotEmpty())
    val names = mutableSetOf("direct", "block", "dns-out")
    val suffix = mutableMapOf<String, Int>()
    val outbounds = JSONArray()
    val endpoints = JSONArray()
    profiles.distinctBy { it.identity }.forEach { profile ->
        val config = JSONObject(ProtocolSingBoxConfig.create(profile))
        val label = profile.name.trim().ifBlank { profile.protocol }
        var tag = label
        while (!names.add(tag)) {
            val number = (suffix[label] ?: 1) + 1
            suffix[label] = number
            tag = "$label ($number)"
        }
        var found = false
        for (key in listOf("outbounds", "endpoints")) {
            val items = config.optJSONArray(key) ?: continue
            for (index in 0 until items.length()) {
                val item = items.getJSONObject(index)
                if (item.optString("tag") != "proxy") continue
                check(!found)
                item.put("tag", tag)
                if (key == "endpoints") endpoints.put(item) else outbounds.put(item)
                found = true
            }
        }
        check(found) { "Не удалось экспортировать один из узлов" }
    }
    outbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))
    val root = JSONObject().put("outbounds", outbounds)
    if (endpoints.length() > 0) root.put("endpoints", endpoints)
    return root.toString(2)
}
