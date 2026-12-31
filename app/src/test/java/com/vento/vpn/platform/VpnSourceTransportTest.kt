package com.vento.vpn.platform

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import org.junit.Assert.*
import org.junit.Test
import org.json.JSONObject

class VpnSourceTransportTest {
    @Test fun activePingMethodUsesEndpointThatSupportsActualHttpMethod(){
        assertEquals("https://www.cloudflare.com/cdn-cgi/trace",activeVpnPingUrl("GET"))
        assertEquals("https://www.gstatic.com/generate_204",activeVpnPingUrl("HEAD"))
        assertThrows(IllegalArgumentException::class.java){activeVpnPingUrl("POST")}
    }
    @Test fun numericAddressesNeverResolveHostname(){
        assertNull(numericVpnAddress("www.example.com"))
        assertNull(numericVpnAddress("127.1"))
        assertNull(numericVpnAddress("0177.0.0.1"))
        assertNotNull(numericVpnAddress("172.19.0.1"))
        assertNotNull(numericVpnAddress("fdfe:dcba:9876::1"))
        assertTrue(parseVpnSourcePrefix("172.19.0.1/30")!!.contains(numericVpnAddress("172.19.0.2")!!))
        assertFalse(parseVpnSourcePrefix("172.19.0.1/30")!!.contains(numericVpnAddress("1.1.1.1")!!))
        assertTrue(parseVpnSourcePrefix("fdfe:dcba:9876::1/126")!!.contains(numericVpnAddress("fdfe:dcba:9876::2")!!))
    }
    @Test fun nativeFlowWitnessIsExactTupleAndProtocol(){
        val witness=VpnFlowWitnesses()
        val src=numericVpnAddress("172.19.0.1")!!
        val dst=numericVpnAddress("1.1.1.1")!!
        witness.expect(src,40001,dst,443).use{ticket->
            witness.observe(17,"172.19.0.1",40001,"1.1.1.1",443)
            witness.observe(6,"10.0.2.16",40001,"1.1.1.1",443)
            witness.observe(6,"172.19.0.1",40002,"1.1.1.1",443)
            witness.observe(6,"172.19.0.1",40001,"8.8.8.8",443)
            assertFalse(ticket.await({true},10))
            witness.observe(6,"172.19.0.1",40001,"1.1.1.1",443)
            assertTrue(ticket.await({true},50))
        }
    }
    @Test fun udpFixtureWitnessNeverSatisfiesTcpOrOtherTuple() {
        val witness=VpnFlowWitnesses()
        val src=numericVpnAddress("172.19.0.1")!!
        val dst=numericVpnAddress("10.0.2.2")!!
        witness.expect(src,40001,dst,38095).use{tcp->
            witness.expectUdpFixture(src,40001,dst,38095).use{udp->
                witness.observe(6,"172.19.0.1",40001,"10.0.2.2",38095)
                assertFalse(udp.await({true},10))
                witness.observe(17,"172.19.0.1",40002,"10.0.2.2",38095)
                assertFalse(udp.await({true},10))
                witness.observe(17,"172.19.0.1",40001,"10.0.2.2",38095)
                assertTrue(udp.await({true},50))
                assertTrue(tcp.await({true},50))
            }
        }
        witness.expectUdpFixture(src,40001,dst,38095).use{next->
            assertFalse(next.await({true},10))
            witness.clear()
            witness.observe(17,"172.19.0.1",40001,"10.0.2.2",38095)
            assertFalse(next.await({true},10))
        }
    }
    @Test fun dnsResponseMustMatchTransactionAndQuestionAndContainValidAddress(){
        val query=VpnDnsWire.query("www.example.com",1,2345)
        val data=ByteArrayOutputStream()
        DataOutputStream(data).apply{
            val head=query.copyOf();head[2]=0x81.toByte();head[3]=0x80.toByte();head[7]=1
            write(head)
            writeShort(0xc00c);writeShort(1);writeShort(1);writeInt(60);writeShort(4)
            write(byteArrayOf(1,1,1,1))
        }
        val response=data.toByteArray()
        assertEquals(listOf(numericVpnAddress("1.1.1.1")),VpnDnsWire.answers(response,"www.example.com",1,2345))
        assertTrue(runCatching{VpnDnsWire.answers(response,"www.example.com",1,2346)}.isFailure)
        assertTrue(runCatching{VpnDnsWire.answers(response,"another.example.com",1,2345)}.isFailure)
        assertTrue(runCatching{VpnDnsWire.answers(response.copyOf(response.size-1),"www.example.com",1,2345)}.isFailure)
        assertTrue(runCatching{VpnDnsWire.answers(response,"www.example.com",28,2345)}.isFailure)
    }
    @Test fun directAndDnsFallbackCannotProveProxy(){
        val safe="""{"route":{"final":"proxy"},"outbounds":[{"type":"socks","tag":"proxy"}],"dns":{"servers":[{"type":"local","tag":"bootstrap"},{"type":"https","tag":"remote","detour":"proxy"}],"final":"remote"}}"""
        val value=vpnProxyProofPolicy(safe)!!
        assertTrue(value.allows(numericVpnAddress("1.1.1.1")!!))
        val r=JSONObject(safe);r.getJSONObject("route").put("rules",org.json.JSONArray().put(JSONObject()
            .put("ip_cidr",org.json.JSONArray().put("192.168.0.0/16")).put("action","route").put("outbound","direct")))
        val p=vpnProxyProofPolicy(r.toString())!!
        assertFalse(p.allows(numericVpnAddress("192.168.1.1")!!))
        assertTrue(p.allows(numericVpnAddress("1.1.1.1")!!))
        r.getJSONObject("route").put("final","direct")
        assertNull(vpnProxyProofPolicy(r.toString()))
        val dns=JSONObject(safe);dns.getJSONObject("dns").put("final","bootstrap")
        assertNull(vpnProxyProofPolicy(dns.toString()))
        fun changeProxy(type:String,detour:String?=null):String{
            val root=JSONObject(safe);val proxy=root.getJSONArray("outbounds").getJSONObject(0)
            proxy.put("type",type);detour?.let{proxy.put("detour",it)}
            return root.toString()
        }
        assertNull(vpnProxyProofPolicy(changeProxy("direct")))
        assertNull(vpnProxyProofPolicy(changeProxy("selector")))
        assertNull(vpnProxyProofPolicy(changeProxy("socks","direct")))
        val wg=JSONObject(safe);wg.remove("outbounds");wg.put("endpoints",org.json.JSONArray().put(JSONObject().put("type","wireguard").put("tag","proxy")))
        assertNotNull(vpnProxyProofPolicy(wg.toString()))
    }
}
