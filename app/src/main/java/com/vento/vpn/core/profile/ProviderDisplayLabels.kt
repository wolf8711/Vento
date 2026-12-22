package com.vento.vpn.core.profile

import org.json.JSONObject

/** Labels are provider-supplied; never infer country/LTE from endpoint hostnames. */
internal fun isGenericProxyLabel(name: String): Boolean =
    name.trim().matches(Regex("(?i)(?:proxy|vless|vmess|trojan|shadowsocks|hysteria2?|tuic|socks|http)(?:[-_ #]+(?:[0-9]+|hy|hyw|tcp|udp))*"))

internal fun providerConfigTitle(document: JSONObject): String? =
    listOf("remarks", "remark", "name", "title", "displayName", "display_name", "profileTitle")
        .mapNotNull { document.opt(it) as? String }.map(String::trim)
        .firstOrNull { it.isNotBlank() && it.length <= 512 && it.none(Char::isISOControl) && !isGenericProxyLabel(it) }
