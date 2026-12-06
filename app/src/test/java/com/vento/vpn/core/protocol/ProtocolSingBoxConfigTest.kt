package com.vento.vpn.core.protocol

import com.vento.vpn.core.profile.*
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class ProtocolSingBoxConfigTest {
    private fun vmess(json: String) = "vmess://" + Base64.getEncoder().withoutPadding()
        .encodeToString(json.toByteArray(Charsets.UTF_8))

    @Test fun vmessOutboundUsesSingBoxFields() {
        val profile = VpnShareLinkParser.parse(vmess(
            """{"ps":"VMess","add":"vmess.example","port":443,"id":"123e4567-e89b-12d3-a456-426614174000","aid":0,"scy":"auto","net":"ws","host":"cdn.example","path":"/ws","tls":"tls","sni":"vmess.example"}"""
        ))
        val config = JSONObject(ProtocolSingBoxConfig.create(profile))
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("vmess", outbound.getString("type"))
        assertEquals("123e4567-e89b-12d3-a456-426614174000", outbound.getString("uuid"))
        assertEquals("cdn.example", outbound.getJSONObject("transport").getJSONObject("headers").getString("Host"))
        assertEquals("vmess.example", outbound.getJSONObject("tls").getString("server_name"))
    }

    @Test fun trojanOutboundUsesPasswordAndTls() {
        val profile = VpnShareLinkParser.parse(
            "trojan://secret@trojan.example:443?type=ws&sni=front.example&host=cdn.example&path=%2Fedge"
        )
        val config = JSONObject(ProtocolSingBoxConfig.create(profile))
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        assertEquals("trojan", outbound.getString("type"))
        assertEquals("secret", outbound.getString("password"))
        assertEquals("front.example", outbound.getJSONObject("tls").getString("server_name"))
        assertEquals("/edge", outbound.getJSONObject("transport").getString("path"))
    }

    @Test fun vlessConfigStillDelegatesToOriginalBuilder() {
        val profile = VpnShareLinkParser.parse(
            "vless://123e4567-e89b-12d3-a456-426614174000@example.org:443?security=tls"
        )
        val config = JSONObject(ProtocolSingBoxConfig.create(profile))
        assertEquals("vless", config.getJSONArray("outbounds").getJSONObject(0).getString("type"))
    }
}
