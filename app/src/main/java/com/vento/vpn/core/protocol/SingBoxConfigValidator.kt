package com.vento.vpn.core.protocol

import org.json.JSONObject
import org.json.JSONArray

/**
 * Lightweight pre-start structural checks for sing-box JSON.
 * Does not replace libbox runtime validation; fails fast on obviously broken configs
 * before TUN is established.
 */
object SingBoxConfigValidator {
    data class Result(val ok: Boolean, val errors: List<String>) {
        val message: String
            get() = if (ok) "ok" else errors.joinToString("; ")
    }

    fun validate(json: String): Result {
        val errors = mutableListOf<String>()
        if (json.isBlank()) {
            return Result(false, listOf("пустая конфигурация"))
        }
        val root = try {
            JSONObject(json)
        } catch (e: Exception) {
            return Result(false, listOf("невалидный JSON: ${e.message ?: "parse error"}"))
        }

        val outbounds = root.optJSONArray("outbounds")
        if (outbounds == null || outbounds.length() == 0) {
            errors += "нет outbounds"
        } else {
            var hasProxy = false
            for (i in 0 until outbounds.length()) {
                val o = outbounds.optJSONObject(i) ?: continue
                val type = o.optString("type")
                if (type.isBlank()) errors += "outbound[$i] без type"
                if (type !in setOf("direct", "block", "dns", "selector", "urltest")) {
                    hasProxy = true
                    if (!o.has("tag")) errors += "outbound[$i] ($type) без tag"
                }
            }
            if (!hasProxy) errors += "нет proxy outbound"
        }

        val inbounds = root.optJSONArray("inbounds")
        if (inbounds != null) {
            for (i in 0 until inbounds.length()) {
                val ib = inbounds.optJSONObject(i) ?: continue
                if (ib.optString("type") == "tun" && !ib.has("tag") && !ib.has("interface_name") && !ib.has("address")) {
                    if (ib.length() <= 1) errors += "tun inbound выглядит пустым"
                }
            }
        }

        fun validPort(value: Any?): Boolean = value is Number &&
            value.toDouble().isFinite() && value.toDouble() == value.toLong().toDouble() &&
            value.toLong() in 0L..65535L
        fun inspectRules(rules: JSONArray?, path: String) {
            if (rules == null) return
            for (i in 0 until rules.length()) {
                val rule = rules.optJSONObject(i) ?: continue
                for (field in listOf("port", "source_port")) {
                    if (!rule.has(field)) continue
                    val value = rule.opt(field)
                    val valid = if (value is JSONArray) value.length() > 0 &&
                        (0 until value.length()).all { validPort(value.opt(it)) } else validPort(value)
                    if (!valid) errors += "$path[$i].$field должен содержать числовые порты"
                }
                inspectRules(rule.optJSONArray("rules"), "$path[$i].rules")
            }
        }
        inspectRules(root.optJSONObject("route")?.optJSONArray("rules"), "route.rules")
        return Result(errors.isEmpty(), errors)
    }

    /** Throws IllegalArgumentException with a user-facing message when invalid. */
    fun requireValid(json: String) {
        val result = validate(json)
        if (!result.ok) {
            throw IllegalArgumentException("Конфигурация отклонена: ${result.message}")
        }
    }
}
