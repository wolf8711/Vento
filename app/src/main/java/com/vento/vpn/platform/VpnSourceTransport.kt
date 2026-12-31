package com.vento.vpn.platform

import android.net.Network
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.IDN
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketAddress
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory
import org.json.JSONArray
import org.json.JSONObject

/** Numeric only; never let a route validation call the system resolver. */
internal fun numericVpnAddress(raw:String):InetAddress? {
    val value=raw.substringBefore('%')
    return if(value.contains(':')){
        if(!value.matches(Regex("[0-9A-Fa-f:.]+")))null else runCatching{InetAddress.getByName(value)}.getOrNull()
    }else{
        val parts=value.split('.')
        if(parts.size!=4 || parts.any{it.isEmpty() || it.length>1&&it.startsWith('0') || it.any{c->c !in '0'..'9'} ||
                it.toIntOrNull()?.let{n->n in 0..255}!=true})null
        else InetAddress.getByAddress(parts.map{it.toInt().toByte()}.toByteArray())
    }
}

internal data class VpnSourcePrefix(val address:InetAddress,val bits:Int){
    init { require(bits in 0..address.address.size*8) }
    fun contains(other:InetAddress):Boolean {
        val a=address.address;val b=other.address
        if(a.size!=b.size)return false
        for(i in 0 until bits){
            val mask=1 shl (7-i%8)
            if((a[i/8].toInt() and mask)!=(b[i/8].toInt() and mask))return false
        }
        return true
    }
}
internal fun parseVpnSourcePrefix(text:String):VpnSourcePrefix? {
    val pieces=text.split('/')
    if(pieces.size !in 1..2)return null
    val addr=numericVpnAddress(pieces[0])?:return null
    val bits=if(pieces.size==1)addr.address.size*8 else pieces[1].toIntOrNull()?:return null
    return runCatching{VpnSourcePrefix(addr,bits)}.getOrNull()
}

/** Observe the precise 5-tuple on the *native TUN* callback, not a second
 * global-network guess. No addresses or ports are written to the journal. */
internal class VpnFlowWitnesses {
    private data class Key(val source:InetAddress,val port:Int,val target:InetAddress,val targetPort:Int,val protocol:Int)
    private val pending=ConcurrentHashMap<Key,CountDownLatch>()
    internal fun expect(source:InetAddress,port:Int,target:InetAddress,targetPort:Int):Ticket =
        register(source,port,target,targetPort,6)
    // Used only by the isolated, synthetic UDP diagnostic. Not a production
    // VPN transport capability or a pre-payload UDP admission mechanism.
    internal fun expectUdpFixture(source:InetAddress,port:Int,target:InetAddress,targetPort:Int):Ticket =
        register(source,port,target,targetPort,17)
    private fun register(source:InetAddress,port:Int,target:InetAddress,targetPort:Int,protocol:Int):Ticket {
        val key=Key(source,port,target,targetPort,protocol);val latch=CountDownLatch(1)
        check(pending.putIfAbsent(key,latch)==null){"Duplicate VPN proof flow"}
        return Ticket(latch){pending.remove(key,latch)}
    }
    fun observe(protocol:Int,source:String,port:Int,target:String,targetPort:Int){
        if(protocol!=6&&protocol!=17)return
        val from=numericVpnAddress(source)?:return
        val to=numericVpnAddress(target)?:return
        pending[Key(from,port,to,targetPort,protocol)]?.countDown()
    }
    fun clear(){ pending.clear() }
    internal class Ticket(private val reached:CountDownLatch,private val remove:()->Unit):Closeable{
        fun await(valid:()->Boolean,timeoutMs:Long):Boolean{
            val until=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(timeoutMs)
            while(valid() && !Thread.currentThread().isInterrupted){
                val remaining=TimeUnit.NANOSECONDS.toMillis(until-System.nanoTime())
                if(remaining<=0)return false
                if(reached.await(remaining.coerceAtMost(25L),TimeUnit.MILLISECONDS))return valid()
            }
            return false
        }
        override fun close(){remove()}
    }
}

/** Direct destination rules are never allowed to satisfy a proxy proof or
 * carry a protected update. Unknown/ambiguous routing or DNS fails closed. */
internal class VpnProxyProofPolicy(private val direct:List<VpnSourcePrefix>){
    fun allows(address:InetAddress)=direct.none{it.contains(address)}
}
internal fun vpnProxyProofPolicy(config:String):VpnProxyProofPolicy?=runCatching {
    val root=JSONObject(config);val route=root.getJSONObject("route")
    if(route.optString("final")!="proxy")return@runCatching null
    // "proxy" must name exactly one supported concrete outbound/endpoint.
    // A selector/urltest/direct tag or detour to an arbitrary other tag is
    // never enough to prove the selected provider. Unknown chains fail closed.
    val outbounds=root.optJSONArray("outbounds")?:JSONArray()
    val endpoints=root.optJSONArray("endpoints")?:JSONArray()
    val outboundProxy=(0 until outbounds.length()).map{outbounds.getJSONObject(it)}.filter{it.optString("tag")=="proxy"}
    val endpointProxy=(0 until endpoints.length()).map{endpoints.getJSONObject(it)}.filter{it.optString("tag")=="proxy"}
    if(outboundProxy.size+endpointProxy.size!=1)return@runCatching null
    val proxy=(outboundProxy+endpointProxy).single()
    if(proxy.optString("detour").isNotBlank() || proxy.has("outbounds"))return@runCatching null
    if(outboundProxy.isNotEmpty()){
        if(proxy.optString("type") !in setOf("vless","vmess","trojan","shadowsocks","hysteria","hysteria2","tuic","socks","http"))return@runCatching null
    }else if(proxy.optString("type")!="wireguard")return@runCatching null
    val direct=mutableListOf<VpnSourcePrefix>()
    val rules=route.optJSONArray("rules")?:JSONArray()
    for(i in 0 until rules.length()){
        val rule=rules.getJSONObject(i)
        if(rule.has("override_address")||rule.has("override_port")||rule.optBoolean("override_destination"))return@runCatching null
        when(rule.optString("action","route")){
            "route"-> when(rule.optString("outbound")){
                "proxy"->Unit
                "direct"->{
                    if(rule.keys().asSequence().any{it !in setOf("ip_cidr","action","outbound")})return@runCatching null
                    val cidrs=rule.optJSONArray("ip_cidr")?:return@runCatching null
                    if(cidrs.length()==0)return@runCatching null
                    for(n in 0 until cidrs.length())direct+=parseVpnSourcePrefix(cidrs.getString(n))?:return@runCatching null
                }
                else->return@runCatching null
            }
            "reject","sniff","hijack-dns"->Unit
            else->return@runCatching null
        }
    }
    val dns=root.getJSONObject("dns");val servers=dns.getJSONArray("servers")
    val configured=(0 until servers.length()).map{servers.getJSONObject(it)}
    if(configured.map{it.optString("tag")}.distinct().size!=configured.size)return@runCatching null
    val safe=configured.filter{
        it.optString("detour")=="proxy" && it.optString("type") in setOf("https","tls","tcp","udp","quic","h3")
    }.map{it.optString("tag")}.toSet()
    if(dns.optString("final") !in safe)return@runCatching null
    val dnsRules=dns.optJSONArray("rules")?:JSONArray()
    for(i in 0 until dnsRules.length()){
        val rule=dnsRules.getJSONObject(i)
        if(rule.optString("action","route")=="reject")continue
        if(rule.optString("server") !in safe)return@runCatching null
    }
    VpnProxyProofPolicy(direct)
}.getOrNull()

/** Source-pinned exact VPN connection. A mere Network ID is not a proof:
 * Android may publish the VPN before netd installs the UID route. A TCP
 * handshake must use our TUN address AND be seen by the native TUN flow
 * callback before the caller can write any application payload. */
internal class VpnSourceTransport(
    private val network:Network,
    private val sources:List<InetAddress>,
    private val dnsEndpoints:List<InetAddress>,
    private val strategy:String?,
    private val policy:VpnProxyProofPolicy,
    private val witnesses:VpnFlowWitnesses,
    private val valid:()->Boolean
){
    fun isCurrent()=runCatching(valid).getOrDefault(false)
    private fun requireCurrent(){if(!isCurrent()||Thread.currentThread().isInterrupted)throw IOException("Current VPN changed")}
    private fun sourceFor(address:InetAddress)=sources.firstOrNull{it.address.size==address.address.size}
        ?:throw IOException("No matching TUN source address")
    private inner class SourceSocket(private val dnsOnly:Boolean):Socket(){
        @Volatile private var ticket:VpnFlowWitnesses.Ticket?=null
        override fun bind(bindpoint:SocketAddress?){throw IOException("Arbitrary local bind is forbidden on VPN proof")}
        override fun connect(endpoint:SocketAddress?,timeout:Int){
            val target=(endpoint as? InetSocketAddress)?.takeIf{!it.isUnresolved}
                ?:throw IOException("VPN source socket requires resolved numeric destination")
            val destination=target.address
            if(dnsOnly){
                if(target.port!=53 || destination !in dnsEndpoints)throw IOException("Not this VPN DNS endpoint")
            }else if(!policy.allows(destination))throw IOException("Destination uses direct VPN policy")
            val source=sourceFor(destination)
            try{
                requireCurrent()
                network.bindSocket(this)
                super.bind(InetSocketAddress(source,0))
                if(localAddress!=source)throw IOException("VPN source address was not bound")
                val witness=witnesses.expect(source,localPort,destination,target.port)
                ticket=witness
                requireCurrent()
                super.connect(target,timeout)
                if(localAddress!=source)throw IOException("TCP used a non-TUN source address")
                if(!witness.await(this@VpnSourceTransport::isCurrent,900L))throw IOException("Native TUN did not observe this TCP flow")
                requireCurrent()
            }catch(error:Exception){
                runCatching{close()};throw error
            }
        }
        override fun connect(endpoint:SocketAddress?)=connect(endpoint,0)
        override fun close(){
            try{super.close()}finally{ticket?.close();ticket=null}
        }
    }
    val socketFactory:SocketFactory=object:SocketFactory(){
        override fun createSocket():Socket{requireCurrent();return SourceSocket(false)}
        override fun createSocket(host:String,port:Int):Socket=throw IOException("Unbound hostname socket is not allowed")
        override fun createSocket(host:String,port:Int,localHost:InetAddress,localPort:Int):Socket=throw IOException("Unbound hostname socket is not allowed")
        override fun createSocket(host:InetAddress,port:Int):Socket=createSocket().also{it.connect(InetSocketAddress(host,port))}
        override fun createSocket(host:InetAddress,port:Int,localHost:InetAddress,localPort:Int):Socket =
            throw IOException("Only the selected VPN source may bind")
    }
    /** TCP DNS ONLY to the virtual resolver in this TUN. Never Network.getAllByName or a physical DNS fallback. */
    fun resolve(host:String):List<InetAddress>{
        requireCurrent()
        numericVpnAddress(host)?.let{return listOf(it).filter{a->sources.any{it.address.size==a.address.size}}}
        val name=VpnDnsWire.hostName(host)
        val kinds=when(strategy){
            "ipv4_only"->listOf(1)
            "ipv6_only"->listOf(28)
            "prefer_ipv6"->listOf(28,1)
            else->listOf(1,28)
        }.filter{kind->sources.any{it.address.size==(if(kind==1)4 else 16)}}
        val deadline=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(3_800L)
        val answers=mutableListOf<InetAddress>()
        for(kind in kinds){
            for(endpoint in dnsEndpoints){
                requireCurrent()
                val remaining=TimeUnit.NANOSECONDS.toMillis(deadline-System.nanoTime())
                if(remaining<=0)break
                try{
                    SourceSocket(true).use{socket->
                        socket.connect(InetSocketAddress(endpoint,53),remaining.coerceAtMost(1_500).toInt().coerceAtLeast(1))
                        requireCurrent()
                        socket.soTimeout=remaining.coerceAtMost(1_500).toInt().coerceAtLeast(1)
                        val id=SecureRandom().nextInt(65536)
                        val query=VpnDnsWire.query(name,kind,id)
                        DataOutputStream(socket.getOutputStream()).apply{writeShort(query.size);write(query);flush()}
                        val input=DataInputStream(socket.getInputStream())
                        val size=input.readUnsignedShort()
                        require(size in 12..65535)
                        val response=ByteArray(size);input.readFully(response)
                        requireCurrent()
                        answers+=VpnDnsWire.answers(response,name,kind,id)
                    }
                    break
                }catch(error:Exception){
                    requireCurrent()
                    // Only another resolver belonging to the exact same TUN.
                }
            }
        }
        requireCurrent()
        return orderFullRouteAddresses(answers.distinct().filter{policy.allows(it)},strategy)
    }
}

/** Small bounded DNS wire codec; no Android/system resolver call, no search suffix. */
internal object VpnDnsWire {
    fun hostName(host:String):String=IDN.toASCII(host.removeSuffix("."),IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT).also{
        require(it.length in 1..253 && it.split('.').all{label->label.length in 1..63})
    }
    fun query(name:String,type:Int,id:Int):ByteArray {
        require(type==1||type==28)
        val out=ByteArrayOutputStream()
        DataOutputStream(out).apply{
            writeShort(id);writeShort(0x0100);writeShort(1);writeShort(0);writeShort(0);writeShort(0)
            for(label in hostName(name).split('.')){
                val bytes=label.toByteArray(Charsets.US_ASCII);writeByte(bytes.size);write(bytes)
            }
            writeByte(0);writeShort(type);writeShort(1)
        }
        return out.toByteArray()
    }
    private fun u16(data:ByteArray,at:Int):Int{
        require(at>=0&&at+2<=data.size)
        return ((data[at].toInt() and 255) shl 8) or (data[at+1].toInt() and 255)
    }
    private fun name(data:ByteArray,start:Int):Pair<String,Int>{
        var p=start;var end=-1;var length=0;val seen=mutableSetOf<Int>();val labels=mutableListOf<String>()
        repeat(128){
            require(p in data.indices && seen.add(p))
            val n=data[p].toInt() and 255
            when{
                n==0->return labels.joinToString(".").lowercase(Locale.ROOT) to if(end<0)p+1 else end
                (n and 0xc0)==0xc0->{
                    require(p+1<data.size)
                    if(end<0)end=p+2
                    p=((n and 0x3f) shl 8) or (data[p+1].toInt() and 255)
                }
                n in 1..63->{
                    require(p+1+n<=data.size)
                    length+=n+1;require(length<=254)
                    labels+=String(data,p+1,n,Charsets.US_ASCII)
                    p+=n+1
                }
                else->throw IOException("Malformed DNS name")
            }
        }
        throw IOException("DNS compression pointer loop")
    }
    fun answers(data:ByteArray,question:String,type:Int,id:Int):List<InetAddress>{
        require(data.size>=12 && u16(data,0)==id && (u16(data,2) and 0x8000)!=0 &&
            (u16(data,2) and 0x0200)==0 && u16(data,4)==1)
        if((u16(data,2) and 15)!=0)return emptyList()
        val q=name(data,12);require(q.first==hostName(question)&&u16(data,q.second)==type&&u16(data,q.second+2)==1)
        var at=q.second+4;val count=u16(data,6);require(count<=256)
        val aliases=mutableMapOf<String,String>();val addresses=mutableListOf<Pair<String,InetAddress>>()
        repeat(count){
            val owner=name(data,at);at=owner.second
            val recordType=u16(data,at);val klass=u16(data,at+2)
            val bytes=u16(data,at+8);val rd=at+10;require(rd+bytes<=data.size)
            if(klass==1){
                if(recordType==5){
                    val alias=name(data,rd);require(alias.second==rd+bytes)
                    aliases[owner.first]=alias.first
                }else if(recordType==type&&((type==1&&bytes==4)||(type==28&&bytes==16))){
                    addresses+=owner.first to InetAddress.getByAddress(data.copyOfRange(rd,rd+bytes))
                }
            }
            at=rd+bytes
        }
        val allowed=mutableSetOf(hostName(question))
        repeat(32){ val next=allowed.mapNotNull{aliases[it]};allowed.addAll(next) }
        return addresses.filter{it.first in allowed}.map{it.second}.distinct()
    }
}
