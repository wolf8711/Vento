package com.vento.vpn.core.profile

import org.json.JSONArray
import org.json.JSONObject
import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor

/** Safe importer for the common Clash/Mihomo proxy and group subset. */
object ClashYamlImporter {
    private const val LIMIT = 2 * 1024 * 1024

    fun looksLikeConfig(value: String): Boolean {
        val text = value.removePrefix("\uFEFF").trimStart()
        val first = text.lineSequence().map(String::trim)
            .firstOrNull { it.isNotEmpty() && !it.startsWith("#") && it != "---" }.orEmpty()
        return first.startsWith("proxies:") || first.startsWith("proxy-groups:") ||
            first.startsWith("mixed-port:") || (first.startsWith("port:") && text.contains("\nproxies:"))
    }

    fun parse(source: String): SingBoxConfigImporter.Result {
        if (source.length > LIMIT) throw VpnShareLinkParseException("Clash/Mihomo YAML больше 2 МБ")
        val options = LoaderOptions().apply {
            isAllowDuplicateKeys = false
            maxAliasesForCollections = 50
            codePointLimit = LIMIT
        }
        val root = runCatching { Yaml(SafeConstructor(options)).load<Any?>(source) as? Map<*, *> }
            .getOrElse { throw VpnShareLinkParseException("Некорректный Clash/Mihomo YAML") }
            ?: throw VpnShareLinkParseException("Пустая конфигурация Clash/Mihomo")
        val proxies = root["proxies"] as? List<*>
            ?: throw VpnShareLinkParseException("В Clash/Mihomo YAML отсутствует список proxies")
        val outbounds = JSONArray()
        val names = linkedMapOf<String, String>()
        val used = linkedSetOf<String>()
        val skipped = linkedSetOf<String>()

        proxies.forEachIndexed { index, item ->
            val p = item as? Map<*, *> ?: run { skipped += "proxy-entry"; return@forEachIndexed }
            val name = p.str("name").ifBlank { "proxy-${index + 1}" }
            val type = p.str("type").lowercase()
            val normalized = if (type == "ss") "shadowsocks" else type
            if (normalized !in setOf("vless", "vmess", "trojan", "shadowsocks", "hysteria", "hysteria2", "tuic")) {
                skipped += type.ifBlank { "unknown" }; return@forEachIndexed
            }
            val server = p.str("server")
            val port = p.value("port")?.toString()?.toIntOrNull()
            if (server.isBlank() || port == null || port !in 1..65535) { skipped += type; return@forEachIndexed }
            val tag = unique(name, used)
            val out = JSONObject().put("type", normalized).put("tag", tag).put("server", server).put("server_port", port)
            when (normalized) {
                "vless", "vmess" -> {
                    val uuid = p.str("uuid")
                    if (uuid.isBlank()) { skipped += type; return@forEachIndexed }
                    out.put("uuid", uuid)
                    if (normalized == "vless") p.str("flow").takeIf(String::isNotBlank)?.let { out.put("flow", it) }
                    else p.value("alter-id", "alter_id")?.toString()?.toIntOrNull()?.let { out.put("alter_id", it) }
                }
                "trojan" -> { val pass=p.str("password"); if(pass.isBlank()){skipped+=type;return@forEachIndexed};out.put("password",pass) }
                "shadowsocks" -> {
                    if (p.str("plugin").isNotBlank()) { skipped += "shadowsocks-plugin"; return@forEachIndexed }
                    val method=p.str("cipher","method"); val pass=p.str("password")
                    if(method.isBlank()||pass.isBlank()){skipped+=type;return@forEachIndexed}
                    out.put("method",method).put("password",pass)
                }
                "hysteria" -> {
                    val auth=p.str("auth-str","auth"); if(auth.isBlank()){skipped+=type;return@forEachIndexed}
                    out.put("auth_str",auth)
                    p.value("up","up-mbps","up_mbps")?.toString()?.let(::bandwidth)?.let { out.put("up_mbps",it) }
                    p.value("down","down-mbps","down_mbps")?.toString()?.let(::bandwidth)?.let { out.put("down_mbps",it) }
                    addObfs(out,p.value("obfs"))
                }
                "hysteria2" -> { val pass=p.str("password");if(pass.isBlank()){skipped+=type;return@forEachIndexed};out.put("password",pass);addObfs(out,p.value("obfs")) }
                "tuic" -> {
                    val uuid=p.str("uuid");val pass=p.str("password")
                    if(uuid.isBlank()||pass.isBlank()){skipped+=type;return@forEachIndexed}
                    out.put("uuid",uuid).put("password",pass)
                    p.str("congestion-controller","congestion_control").takeIf(String::isNotBlank)?.let { out.put("congestion_control",it) }
                    p.str("udp-relay-mode","udp_relay_mode").takeIf(String::isNotBlank)?.let { out.put("udp_relay_mode",it) }
                }
            }
            val reality=p.value("reality-opts","reality_opts") as? Map<*,*>
            if(p.bool("tls")||reality!=null){
                val tls=JSONObject().put("enabled",true)
                p.str("servername","server-name","sni").takeIf(String::isNotBlank)?.let { tls.put("server_name",it) }
                if(p.bool("skip-cert-verify","skip_cert_verify")) tls.put("insecure",true)
                val alpn=p.value("alpn")?.let(::strings).orEmpty();if(alpn.isNotEmpty())tls.put("alpn",JSONArray(alpn))
                p.str("client-fingerprint","client_fingerprint").takeIf(String::isNotBlank)?.let { tls.put("utls",JSONObject().put("enabled",true).put("fingerprint",it)) }
                if(reality!=null){
                    val r=JSONObject().put("enabled",true)
                    reality.str("public-key","public_key").takeIf(String::isNotBlank)?.let { r.put("public_key",it) }
                    reality.str("short-id","short_id").takeIf(String::isNotBlank)?.let { r.put("short_id",it) }
                    tls.put("reality",r)
                }
                out.put("tls",tls)
            }
            val network=p.str("network").ifBlank { "tcp" }.lowercase()
            if(network!="tcp"){
                val transport=JSONObject().put("type",network)
                val optKey=when(network){"ws"->listOf("ws-opts","ws_opts");"grpc"->listOf("grpc-opts","grpc_opts");"h2","http"->listOf("h2-opts","h2_opts","http-opts","http_opts");"xhttp"->listOf("xhttp-opts","xhttp_opts");else->emptyList()}
                val opts=p.value(*optKey.toTypedArray()) as? Map<*,*>
                if(opts!=null){
                    opts.str("path").takeIf(String::isNotBlank)?.let { transport.put("path",it) }
                    val headers=opts.value("headers") as? Map<*,*>
                    headers?.str("Host","host")?.takeIf(String::isNotBlank)?.let { transport.put("headers",JSONObject().put("Host",it)) }
                    opts.str("grpc-service-name","service-name","service_name").takeIf(String::isNotBlank)?.let { transport.put("service_name",it) }
                    opts.str("mode").takeIf(String::isNotBlank)?.let { transport.put("mode",it) }
                    opts.value("extra")?.let { transport.put("extra",if(it is Map<*,*>) JSONObject(it.entries.associate { e->e.key.toString() to e.value }) else it.toString()) }
                }
                out.put("transport",transport)
            }
            outbounds.put(out); names.putIfAbsent(name,tag)
        }

        (root["proxy-groups"] as? List<*>).orEmpty().forEachIndexed { index,item ->
            val g=item as? Map<*,*> ?: return@forEachIndexed
            val type=when(g.str("type").lowercase()){"select"->"selector";"url-test"->"urltest";"fallback"->"fallback";else->{skipped+="proxy-group:${g.str("type")}";return@forEachIndexed}}
            val members=(g["proxies"] as? List<*>).orEmpty().mapNotNull { it?.toString()?.let(names::get) }.distinct()
            if(members.isNotEmpty())outbounds.put(JSONObject().put("type",type).put("tag",g.str("name").ifBlank{"group-${index+1}"}).put("outbounds",JSONArray(members)))
        }
        if(outbounds.length()==0)return SingBoxConfigImporter.Result(emptyList(),skipped.toList())
        val result=SingBoxConfigImporter.parse(JSONObject().put("outbounds",outbounds).toString())
        return result.copy(skippedTypes=(skipped+result.skippedTypes).distinct())
    }

    private fun addObfs(out:JSONObject,value:Any?){
        if(value==null)return
        val map=value as? Map<*,*>
        val kind=map?.str("type")?:value.toString()
        val pass=map?.str("password").orEmpty()
        if(kind.isNotBlank())out.put("obfs",JSONObject().put("type",kind).put("password",pass))
    }
    private fun unique(name:String,used:MutableSet<String>):String{if(used.add(name))return name;var n=2;while(!used.add("$name ($n)"))n++;return "$name ($n)"}
    private fun bandwidth(v:String)=Regex("""^\s*(\d+)""").find(v)?.groupValues?.get(1)?.toIntOrNull()
    private fun strings(v:Any?):List<String> = when(v){is List<*>->v.mapNotNull{it?.toString()?.takeIf(String::isNotBlank)};is String->v.split(',').map(String::trim).filter(String::isNotBlank);else->emptyList()}
    private fun Map<*,*>.value(vararg keys:String):Any?{keys.forEach{if(containsKey(it))return this[it]};return null}
    private fun Map<*,*>.str(vararg keys:String)=value(*keys)?.toString()?.trim().orEmpty()
    private fun Map<*,*>.bool(vararg keys:String)=value(*keys)?.let{it==true||it.toString().equals("true",true)||it.toString()=="1"}==true
}
