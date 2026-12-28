package com.vento.vpn.platform

import org.json.JSONArray
import org.json.JSONObject

/** Check the *effective live core configuration*, not just a UI toggle.
 * This intentionally declines ambiguous provider/endpoint and direct policies. */
internal fun lanSharingConfigSafe(config:String):Boolean = runCatching {
    val root=JSONObject(config)
    val route=root.getJSONObject("route")
    if(route.optString("final")!="proxy")return@runCatching false
    val rules=route.optJSONArray("rules") ?: JSONArray()
    for(i in 0 until rules.length()){
        val rule=rules.getJSONObject(i)
        when(rule.optString("action","route")){
            "route"->if(rule.optString("outbound")!="proxy")return@runCatching false
            "reject","sniff","hijack-dns"->Unit
            else->return@runCatching false
        }
    }
    val inbounds=root.getJSONArray("inbounds")
    val tun=(0 until inbounds.length()).map { inbounds.getJSONObject(it) }.singleOrNull{it.optString("type")=="tun"}
        ?:return@runCatching false
    if(!tun.optBoolean("auto_route") || !tun.optBoolean("strict_route"))return@runCatching false
    val full=tun.optJSONArray("route_address") ?:return@runCatching false
    val addresses=(0 until full.length()).map{full.getString(it)}.toSet()
    if(!addresses.containsAll(setOf("0.0.0.0/0","::/0")))return@runCatching false
    for(key in listOf("include_package","exclude_package","route_exclude_address","inet4_route_exclude_address",
        "inet6_route_exclude_address","route_exclude_address_set","include_interface","exclude_interface",
        "include_uid","exclude_uid","include_uid_range","exclude_uid_range")){
        if(tun.optJSONArray(key)?.length()?.let{it>0}==true || tun.has(key)&&tun.optJSONArray(key)==null)return@runCatching false
    }
    val outbounds=root.optJSONArray("outbounds") ?:return@runCatching false
    val proxy=(0 until outbounds.length()).map{outbounds.getJSONObject(it)}.singleOrNull{it.optString("tag")=="proxy"}
        ?:return@runCatching false
    if(proxy.optString("type") !in setOf("vless","vmess","trojan","shadowsocks","hysteria","hysteria2","tuic","socks","http") ||
        proxy.optString("detour").isNotBlank())return@runCatching false
    val dns=root.getJSONObject("dns")
    val final=dns.optString("final")
    val servers=dns.getJSONArray("servers")
    val resolver=(0 until servers.length()).map{servers.getJSONObject(it)}.singleOrNull{it.optString("tag")==final}
        ?:return@runCatching false
    if(resolver.optString("type")!="https" || resolver.optString("detour")!="proxy")return@runCatching false
    val dnsRules=dns.optJSONArray("rules") ?: JSONArray()
    for(i in 0 until dnsRules.length())if(dnsRules.getJSONObject(i).optString("server")!=final)return@runCatching false
    true
}.getOrDefault(false)
