package com.vento.vpn.core.diagnostics

import org.json.JSONObject

/** Production startup changes only logging verbosity, never routing, DNS or outbounds. */
internal object NativeLogPolicy {
    fun level(detailed: Boolean): String = if (detailed) "debug" else "warn"

    fun applyTo(root: JSONObject, detailed: Boolean): JSONObject {
        val log = root.optJSONObject("log") ?: JSONObject()
        log.put("level", level(detailed))
        root.put("log", log)
        return root
    }

    fun configure(config: String, detailed: Boolean): String = applyTo(JSONObject(config), detailed).toString()
}
