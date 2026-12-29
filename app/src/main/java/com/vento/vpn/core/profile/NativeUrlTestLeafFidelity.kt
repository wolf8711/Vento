package com.vento.vpn.core.profile

import com.vento.vpn.core.protocol.ProtocolSingBoxConfig
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

/**
 * Conservative source fidelity gate for catalog-only sing-box groups.
 * No DNS, sockets, raw provider config execution or runtime permission.
 * A missing proof leaves all existing server rows and legacy behavior intact.
 */
internal object NativeUrlTestLeafFidelity {
    private val uiFields = providerLabelFields.toSet() + setOf("description", "serverDescription", "meta")
    private val admittedTypes = setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2", "tuic", "socks", "http")

    // The existing sing-box importer does not preserve root-level DNS, routing,
    // policy or endpoint semantics. Never treat those documents as lossless.
    fun catalogOnly(root: JSONObject): Boolean =
        root.keys().asSequence().all { it == "outbounds" || it in uiFields }

    fun proveLeaf(source: JSONObject, profile: VpnProfile): String? = runCatching {
        val generated = JSONObject(ProtocolSingBoxConfig.create(profile, fullRoute = true))
        val proxy = concrete(generated)
        val actual = JSONObject(proxy.toString()).apply { remove("tag") }
        val declared = JSONObject(source.toString()).apply {
            remove("tag")
            uiFields.forEach { remove(it) }
            // Pinned sing-box-lx SOCKS constructor defaults omitted Version to SOCKS5.
            if (opt("type") == "socks" && !has("version")) put("version", "5")
        }
        // Only literal IPv4 VLESS peers can ignore an added bootstrap resolver.
        // There is no hostname resolution for a literal; never infer that
        // a hostname's source DNS policy is equivalent to Vento's resolver.
        val address = declared.opt("server") as? String
        if (declared.opt("type") == "vless" && address != null && isLiteralIPv4(address) &&
            !declared.has("domain_resolver") && actual.opt("domain_resolver") == "bootstrap-dns")
            declared.put("domain_resolver", "bootstrap-dns")
        require(canonical(declared) == canonical(actual))
        fingerprint(proxy)
    }.getOrNull()

    fun concrete(root: JSONObject): JSONObject {
        require((root.optJSONArray("endpoints")?.length() ?: 0) == 0)
        val out = root.getJSONArray("outbounds")
        val proxy = (0 until out.length()).map { out.getJSONObject(it) }.single { it.optString("tag") == "proxy" }
        require(proxy.optString("type") in admittedTypes && !proxy.has("detour") &&
            !proxy.has("outbounds") && !proxy.has("multiplex") &&
            proxy.optJSONObject("transport")?.optString("type") != "xhttp")
        return proxy
    }

    /** Sorted keys, exact typed JSON, array order preserved. No raw fields in proof. */
    fun fingerprint(proxy: JSONObject): String {
        val normalized = JSONObject(proxy.toString()).apply { remove("tag") }
        val digest = MessageDigest.getInstance("SHA-256").digest(canonical(normalized).toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    private fun isLiteralIPv4(s: String): Boolean {
        val parts = s.split('.')
        return parts.size == 4 && parts.all { p ->
            p.matches(Regex("0|[1-9][0-9]{0,2}")) && (p.toIntOrNull() ?: 256) <= 255
        }
    }

    private fun canonical(value: Any?): String = when (value) {
        null, JSONObject.NULL -> "null"
        is JSONObject -> value.keys().asSequence().sorted().joinToString(",", "{", "}") {
            JSONObject.quote(it) + ":" + canonical(value.get(it))
        }
        is JSONArray -> (0 until value.length()).joinToString(",", "[", "]") { canonical(value.get(it)) }
        is String -> JSONObject.quote(value)
        is Boolean -> value.toString()
        is Number -> JSONObject.numberToString(value)
        else -> error("Unsupported JSON value")
    }
}
