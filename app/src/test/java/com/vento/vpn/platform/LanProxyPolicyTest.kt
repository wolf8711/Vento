package com.vento.vpn.platform

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.util.Base64
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class LanProxyPolicyTest {
    private val auth=LanCredentials("vento","not-a-live-secret")
    private fun addr(s:String)=InetAddress.getByName(s)
    private fun socks(vararg tail:Int):ByteArray {
        val user=auth.username.toByteArray();val pass=auth.password.toByteArray()
        return byteArrayOf(5,1,2,1,user.size.toByte())+user+byteArrayOf(pass.size.toByte())+pass+tail.map{it.toByte()}.toByteArray()
    }
    private fun negotiate(data:ByteArray):Pair<LanProxyRequest?,ByteArray>{
        val out=ByteArrayOutputStream()
        val r=LanProxyProtocol.negotiate(ByteArrayInputStream(data),out,auth)
        return r to out.toByteArray()
    }
    @Test fun privateInterfaceAndSameSubnetOnly(){
        val binding=LanBinding("wlan0",addr("192.168.43.1") as Inet4Address,24)
        assertTrue(binding.accepts(addr("192.168.43.1"),addr("192.168.43.2")))
        for(x in listOf("127.0.0.1","192.168.44.2","192.168.43.0","192.168.43.255","8.8.8.8"))
            assertFalse(binding.accepts(binding.address,addr(x)))
        assertFalse(binding.accepts(addr("192.168.43.9"),addr("192.168.43.2")))
        for(x in listOf("0.0.0.0","127.0.0.1","8.8.8.8")){
            assertTrue(runCatching{LanBinding("wlan0",addr(x) as Inet4Address,24)}.isFailure)
        }
    }
    @Test fun rejectPrivateReservedAndMixedAnswers(){
        for(x in listOf("0.0.0.0","127.0.0.1","10.0.0.1","172.16.0.1","192.168.1.1","169.254.169.254",
            "100.64.0.1","224.0.0.1","255.255.255.255","192.0.2.1","198.18.0.1","198.51.100.1","203.0.113.1",
            "::","::1","fc00::1","fe80::1","ff02::1","::ffff:127.0.0.1","2001:db8::1","2002:7f00:1::1"))
            assertNull(x,lanTarget(x,443))
        assertNotNull(lanTarget("1.1.1.1",443))
        assertNotNull(lanTarget("2606:4700:4700::1111",443))
        for(x in listOf("localhost","metadata.google.internal","a.local","127.1","2130706433","0177.0.0.1","127.0.0.1.","foo@bar.com","a%z.com"))
            assertNull(x,lanTarget(x,443))
        val t=lanTarget("example.com",443)!!
        assertTrue(lanPublicTargets(t){listOf(addr("1.1.1.1"),addr("127.0.0.1"))}.isEmpty())
        assertEquals(listOf(addr("1.1.1.1")),lanPublicTargets(t){listOf(addr("1.1.1.1"))})
    }
    @Test fun socksRequiresAuthenticationAndConnectOnly(){
        assertArrayEquals(byteArrayOf(5,-1),negotiate(byteArrayOf(5,1,0)).second)
        val invalid=byteArrayOf(5,1,2,1,1,'x'.code.toByte(),1,'y'.code.toByte())
        assertArrayEquals(byteArrayOf(5,2,1,1),negotiate(invalid).second)
        val req=negotiate(socks(5,1,0,1,1,1,1,1,1,187))
        assertEquals("1.1.1.1",req.first!!.target.host)
        assertEquals(443,req.first!!.target.port)
        assertArrayEquals(byteArrayOf(5,2,1,0),req.second)
        assertNull(negotiate(socks(5,3,0,1,1,1,1,1,1,187)).first)
        assertNull(negotiate(socks(5,2,0,1,1,1,1,1,1,187)).first)
        assertNull(negotiate(socks(5,1,0,1,127,0,0,1,0,80)).first)
    }
    @Test fun unsupportedCommandsConsumeCompleteBoundedRequest(){
        for(cmd in listOf(2,3)){
            val input=ByteArrayInputStream(socks(5,cmd,0,1,1,1,1,1,0,53))
            val output=ByteArrayOutputStream()
            assertNull(LanProxyProtocol.negotiate(input,output,auth))
            assertEquals(0,input.available())
            assertEquals(7,output.toByteArray()[5].toInt())
        }
    }
    @Test fun httpConnectOnlyWithBasicAndNoBody(){
        fun req(headers:String,authority:String="example.com:443")=negotiate(("CONNECT $authority HTTP/1.1\r\n$headers\r\n").toByteArray())
        assertTrue(String(req("").second).startsWith("HTTP/1.1 407"))
        val basic=Base64.getEncoder().encodeToString("${auth.username}:${auth.password}".toByteArray())
        val header="Proxy-Authorization: Basic $basic\r\n"
        assertEquals("example.com",req(header).first!!.target.host)
        assertNull(req(header,"127.0.0.1:80").first)
        assertNull(req(header+"Transfer-Encoding: chunked\r\n").first)
        assertNull(req(header+"Content-Length: 1\r\n").first)
        assertTrue(runCatching{req(header+header)}.isFailure)
        assertNull(negotiate("GET http://example.com/ HTTP/1.1\r\n\r\n".toByteArray()).first)
        assertFalse(auth.toString().contains(auth.password))
    }
    @Test fun effectiveConfigProhibitsDirectSplitAndDnsFallback(){
        val safe="""{"route":{"final":"proxy"},"inbounds":[{"type":"tun","auto_route":true,"strict_route":true,"route_address":["0.0.0.0/0","::/0"]}],"outbounds":[{"type":"socks","tag":"proxy"},{"type":"direct","tag":"direct"}],"dns":{"servers":[{"type":"local","tag":"bootstrap-dns"},{"type":"https","tag":"remote","detour":"proxy"}],"final":"remote"}}"""
        assertTrue(lanSharingConfigSafe(safe))
        fun change(f:(JSONObject)->Unit)=JSONObject(safe).also(f).toString()
        assertFalse(lanSharingConfigSafe(change{it.getJSONObject("route").put("final","direct")}))
        assertFalse(lanSharingConfigSafe(change{it.getJSONObject("route").put("rules",org.json.JSONArray().put(JSONObject().put("outbound","direct")))}))
        assertFalse(lanSharingConfigSafe(change{it.getJSONObject("route").put("rules",org.json.JSONArray().put(JSONObject().put("ip_is_private",true).put("action","route").put("outbound","direct")))}))
        assertFalse(lanSharingConfigSafe(change{it.getJSONArray("inbounds").getJSONObject(0).put("route_exclude_address",org.json.JSONArray().put("192.168.0.0/16"))}))
        assertFalse(lanSharingConfigSafe(change{it.getJSONArray("inbounds").getJSONObject(0).put("exclude_package",org.json.JSONArray().put("com.vento.vpn"))}))
        assertFalse(lanSharingConfigSafe(change{it.getJSONArray("inbounds").getJSONObject(0).put("include_package",org.json.JSONArray().put("com.vento.vpn"))}))
        assertFalse(lanSharingConfigSafe(change{it.getJSONObject("dns").put("final","bootstrap-dns")}))
        assertFalse(lanSharingConfigSafe(change{it.getJSONObject("dns").getJSONArray("servers").getJSONObject(1).put("detour","direct")}))
        assertFalse(lanSharingConfigSafe(change{it.getJSONArray("outbounds").getJSONObject(0).put("type","direct")}))
        assertFalse(lanSharingConfigSafe(change{it.getJSONArray("inbounds").getJSONObject(0).put("route_address",org.json.JSONArray().put("1.1.1.1/32"))}))
    }
}
