package com.vento.vpn.platform

import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.IDN
import java.net.Inet4Address
import java.net.InetAddress
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale
import java.util.concurrent.TimeUnit

/** Scope the client to the selected private IPv4 LAN, never wildcard/loopback. */
internal data class LanBinding(val interfaceName: String, val address: Inet4Address, val prefixLength: Int, val interfaceIndex: Int = 0, val networkHandle: Long? = null) {
    init { require(isLanPrivate(address) && prefixLength in 8..30) }
    fun accepts(local: InetAddress, remote: InetAddress): Boolean {
        if (local != address || remote !is Inet4Address || !isLanPrivate(remote)) return false
        val mask = -1 shl (32-prefixLength)
        fun number(a: InetAddress) = a.address.fold(0) { n,b -> (n shl 8) or (b.toInt() and 255) }
        val net = number(address) and mask
        val client = number(remote)
        return (client and mask) == net && client != net && client != (net or mask.inv())
    }
}
internal fun isLanPrivate(address: InetAddress): Boolean {
    if (address !is Inet4Address) return false
    val b=address.address.map { it.toInt() and 255 }
    return b[0]==10 || b[0]==172 && b[1] in 16..31 || b[0]==192 && b[1]==168
}

/** Public unicast destinations only. Reject mapped/tunnel/special-use IPv6 and
 * IPv4 local, metadata, multicast, CGNAT, benchmark/documentation and reserved ranges. */
internal fun isLanProxyPublic(address: InetAddress): Boolean {
    if(address.isAnyLocalAddress || address.isLoopbackAddress || address.isLinkLocalAddress ||
        address.isSiteLocalAddress || address.isMulticastAddress) return false
    val b=address.address.map { it.toInt() and 255 }
    if(b.size==4) {
        val (a,c,d)=b
        return !(a==0 || a==10 || a==127 || a>=224 || a==100 && c in 64..127 ||
            a==169 && c==254 || a==172 && c in 16..31 || a==192 && (
                c==168 || c==0 && d in setOf(0,2) || c==88 && d==99) ||
            a==198 && (c in 18..19 || c==51 && d==100) || a==203 && c==0 && d==113)
    }
    if(b.size!=16 || b[0] !in 0x20..0x3f) return false
    if(b[0]==0x20 && b[1]==0x02) return false // 6to4
    if(b[0]==0x20 && b[1]==0x01 &&
        (b[2]<=1 || b[2]==0x0d && b[3]==0xb8)) return false
    if(b[0]==0x3f && b[1]==0xff && (b[2] and 0xf0)==0) return false
    return true
}

internal data class LanTarget(val host: String, val port: Int, val numeric: InetAddress?)
internal fun lanTarget(raw: String, port: Int): LanTarget? {
    if(port !in 1..65535 || raw.length !in 1..253 || raw.any { it.isWhitespace() || it.isISOControl() } ||
        raw.any { it in "%/\\@?#[]\u0000" }) return null
    if(':' in raw) {
        if(!raw.matches(Regex("[0-9A-Fa-f:.]+")) || raw.contains('.')) return null
        val address=runCatching { InetAddress.getByName(raw) }.getOrNull() ?: return null
        if(address.address.size!=16 || !isLanProxyPublic(address)) return null
        return LanTarget(raw,port,address)
    }
    if(raw.all { it.isDigit() || it=='.' }) {
        val octets=raw.split('.')
        if(octets.size!=4 || octets.any { it.isEmpty() || it.length>1 && it.startsWith("0") ||
                it.toIntOrNull()?.let { n -> n in 0..255 } != true }) return null
        val address=InetAddress.getByAddress(octets.map { it.toInt().toByte() }.toByteArray())
        if(!isLanProxyPublic(address))return null
        return LanTarget(raw,port,address)
    }
    val host=runCatching { IDN.toASCII(raw,IDN.USE_STD3_ASCII_RULES).lowercase(Locale.ROOT) }.getOrNull() ?: return null
    if(!host.contains('.') || host.endsWith('.') || host.length>253 ||
        host.split('.').any { it.isEmpty() || it.length>63 || it.startsWith('-') || it.endsWith('-') } ||
        host.substringAfterLast('.') in setOf("localhost","local","internal","test","invalid","onion","lan","home","example","arpa") ||
        host.last().isDigit())return null
    return LanTarget(host,port,null)
}

internal fun lanPublicTargets(target: LanTarget, resolve: (String)->List<InetAddress>): List<InetAddress> {
    val answers=target.numeric?.let(::listOf) ?: resolve(target.host)
    // Reject mixed/rebinding answers rather than silently selecting the public member.
    if(answers.isEmpty() || answers.size>32 || answers.any { !isLanProxyPublic(it) })return emptyList()
    return answers.distinct().sortedBy { it.address.size } // numeric IPv4 first; no re-resolution
}

internal class LanCredentials(val username: String, val password: String) {
    private val user=username.toByteArray(Charsets.UTF_8)
    private val secret=password.toByteArray(Charsets.UTF_8)
    fun accepts(u: ByteArray,p:ByteArray):Boolean =
        MessageDigest.isEqual(user,u) and MessageDigest.isEqual(secret,p)
    fun acceptsBasic(encoded:String):Boolean {
        if(encoded.length !in 1..512)return false
        val decoded=runCatching { Base64.getDecoder().decode(encoded) }.getOrNull() ?: return false
        val i=decoded.indexOf(':'.code.toByte())
        return i>0 && accepts(decoded.copyOfRange(0,i),decoded.copyOfRange(i+1,decoded.size))
    }
    override fun toString()="LanCredentials([redacted])"
}

internal enum class LanProxyKind { SOCKS5, HTTP }
internal data class LanProxyRequest(val kind: LanProxyKind,val target:LanTarget)
internal enum class LanReply { BAD, DENIED, UNSUPPORTED, UNREACHABLE, SUCCESS }

internal object LanProxyProtocol {
    private fun readByte(input:InputStream):Int=input.read().also { if(it<0)throw EOFException() }
    private fun exact(input:InputStream,n:Int):ByteArray {
        require(n in 1..8192)
        val b=ByteArray(n); var at=0
        while(at<n){val got=input.read(b,at,n-at);if(got<=0)throw EOFException();at+=got}
        return b
    }
    private fun write(out:OutputStream,vararg bytes:Int){out.write(bytes.map { it.toByte() }.toByteArray());out.flush()}
    private fun line(input:InputStream,first:Int=-1):String {
        val b=java.io.ByteArrayOutputStream()
        if(first>=0)b.write(first)
        while(b.size()<2048) {
            val x=readByte(input)
            if(x==13){require(readByte(input)==10);return b.toString("US-ASCII")}
            require(x in 32..126 || x==9)
            b.write(x)
        }
        throw IllegalArgumentException("header too long")
    }
    fun negotiate(input:InputStream,out:OutputStream,auth:LanCredentials):LanProxyRequest? {
        val first=readByte(input)
        return if(first==5)socks(input,out,auth) else http(input,out,auth,first)
    }
    private fun socks(input:InputStream,out:OutputStream,auth:LanCredentials):LanProxyRequest? {
        val count=readByte(input)
        if(count==0){write(out,5,255);return null}
        val methods=exact(input,count)
        if(2.toByte() !in methods){write(out,5,255);return null}
        write(out,5,2)
        if(readByte(input)!=1){write(out,1,1);return null}
        val un=readByte(input);if(un==0){write(out,1,1);return null}
        val user=exact(input,un)
        val pn=readByte(input);if(pn==0){write(out,1,1);return null}
        val pass=exact(input,pn)
        if(!auth.accepts(user,pass)){write(out,1,1);return null}
        write(out,1,0)
        if(readByte(input)!=5){reply(out,LanProxyKind.SOCKS5,LanReply.BAD);return null}
        val cmd=readByte(input)
        if(readByte(input)!=0){reply(out,LanProxyKind.SOCKS5,LanReply.BAD);return null}
        val host=when(readByte(input)){
            1->InetAddress.getByAddress(exact(input,4)).hostAddress
            4->InetAddress.getByAddress(exact(input,16)).takeIf{it.address.size==16}?.hostAddress
            3->{val n=readByte(input);if(n==0)null else String(exact(input,n),Charsets.US_ASCII)}
            else->null
        }
        if(host==null){reply(out,LanProxyKind.SOCKS5,LanReply.BAD);return null}
        val port=(readByte(input) shl 8) or readByte(input)
        // Consume the complete bounded request before denying unsupported
        // BIND/UDP: otherwise unread fragmented TCP bytes can force an RST
        // instead of the standards-compliant 0x07 response.
        if(cmd!=1){reply(out,LanProxyKind.SOCKS5,LanReply.UNSUPPORTED);return null}
        val target=lanTarget(host,port)
        if(target==null){reply(out,LanProxyKind.SOCKS5,LanReply.DENIED);return null}
        return LanProxyRequest(LanProxyKind.SOCKS5,target)
    }
    private fun http(input:InputStream,out:OutputStream,auth:LanCredentials,first:Int):LanProxyRequest? {
        val request=line(input,first).split(' ')
        if(request.size!=3 || request[0]!="CONNECT" || request[2] !in setOf("HTTP/1.0","HTTP/1.1")){
            reply(out,LanProxyKind.HTTP,LanReply.UNSUPPORTED);return null
        }
        var headerBytes=request.sumOf{it.length};var authValue:String?=null;var body=false
        var ended=false
        repeat(64){
            if(ended)return@repeat
            val h=line(input)
            headerBytes+=h.length+2;require(headerBytes<=8192)
            if(h.isEmpty()){ended=true;return@repeat}
            val colon=h.indexOf(':');require(colon>0)
            val name=h.substring(0,colon).lowercase(Locale.ROOT)
            require(name.matches(Regex("[a-z0-9-]+")))
            val value=h.substring(colon+1).trim()
            when(name){
                "proxy-authorization"->{require(authValue==null);authValue=value}
                "content-length"->if(value!="0")body=true
                "transfer-encoding"->body=true
            }
        }
        if(!ended || body){reply(out,LanProxyKind.HTTP,LanReply.BAD);return null}
        val authorization=authValue
        if(authorization==null || !authorization.startsWith("Basic ",true) ||
            !auth.acceptsBasic(authorization.substring(6))) {
            out.write(("HTTP/1.1 407 Proxy Authentication Required\r\n"+
                "Proxy-Authenticate: Basic realm=\"Vento LAN\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").toByteArray(Charsets.US_ASCII))
            out.flush();return null
        }
        val authority=request[1]
        val host:String
        val portText:String
        if(authority.startsWith("[")) {
            val end=authority.indexOf(']')
            if(end<=1 || authority.getOrNull(end+1)!=':'){reply(out,LanProxyKind.HTTP,LanReply.BAD);return null}
            host=authority.substring(1,end);portText=authority.substring(end+2)
        } else {
            if(authority.count{it==':'}!=1){reply(out,LanProxyKind.HTTP,LanReply.BAD);return null}
            host=authority.substringBefore(':');portText=authority.substringAfter(':')
        }
        val port=portText.toIntOrNull()
        val target=port?.let { lanTarget(host,it) }
        if(target==null){reply(out,LanProxyKind.HTTP,LanReply.DENIED);return null}
        return LanProxyRequest(LanProxyKind.HTTP,target)
    }
    fun reply(out:OutputStream,kind:LanProxyKind,result:LanReply) {
        if(kind==LanProxyKind.SOCKS5) {
            val code=when(result){
                LanReply.SUCCESS->0;LanReply.DENIED->2;LanReply.UNREACHABLE->4
                LanReply.UNSUPPORTED->7;LanReply.BAD->1
            }
            // BND address/port not disclosed; the listener itself never binds wildcard.
            write(out,5,code,0,1,0,0,0,0,0,0)
        } else {
            val status=when(result){
                LanReply.SUCCESS->"200 Connection Established";LanReply.DENIED->"403 Forbidden"
                LanReply.UNREACHABLE->"503 Service Unavailable";LanReply.UNSUPPORTED->"405 Method Not Allowed";LanReply.BAD->"400 Bad Request"
            }
            val headers=if(result==LanReply.SUCCESS)"" else "Connection: close\r\nContent-Length: 0\r\n"
            out.write("HTTP/1.1 $status\r\n$headers\r\n".toByteArray(Charsets.US_ASCII));out.flush()
        }
    }
}

/** Limit the whole greeting, not merely each individual slow read. */
internal class LanDeadline(private val input:InputStream,private val timeout:(Int)->Unit, millis:Long):InputStream() {
    private val deadline=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(millis)
    private fun checkTime(){val left=TimeUnit.NANOSECONDS.toMillis(deadline-System.nanoTime());if(left<=0)throw java.net.SocketTimeoutException();timeout(left.coerceAtMost(1000).toInt())}
    override fun read():Int { checkTime();return input.read() }
    override fun read(b:ByteArray,off:Int,len:Int):Int {checkTime();return input.read(b,off,len)}
}
