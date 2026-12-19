package com.vento.vpn.core.protocol

import org.json.JSONObject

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
