package com.vento.vpn.core.protocol.vless

import com.vento.vpn.core.profile.VlessProfile
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VlessWsHostDiagnosticTest {
    private val profile = VlessProfile(
        id = "00112233-4455-6677-8899-aabbccddeeff",
        server = "185.178.208.140",
        port = 443,
        name = "ws-host-diagnostic",
        network = "ws",
        security = "tls",
        flow = null,
        serverName = "cubeland.top",
        fingerprint = "firefox",
        publicKey = null,
        shortId = null,
        spiderX = null,
        path = "/api/v2/client/session/connect",
        hostHeader = null,
        serviceName = null,
        alpn = listOf("http/1.1"),
        allowInsecure = false
    )

    @Test
    fun comparesOnlyWebSocketHostHeaderAndPreservesSniAndPath() {
        val withoutHost = JSONObject(
            VlessSingBoxConfig.create(profile, wsHostMode = VlessWsHostMode.OMIT)
        )
        val withSniHost = JSONObject(
            VlessSingBoxConfig.create(profile, wsHostMode = VlessWsHostMode.SNI_FALLBACK)
        )

        val outboundA = withoutHost.getJSONArray("outbounds").getJSONObject(0)
        val outboundB = withSniHost.getJSONArray("outbounds").getJSONObject(0)
        val transportA = outboundA.getJSONObject("transport")
        val transportB = outboundB.getJSONObject("transport")

        assertEquals("/api/v2/client/session/connect", transportA.getString("path"))
        assertEquals(transportA.getString("path"), transportB.getString("path"))
        assertFalse(transportA.has("headers"))
        assertEquals("cubeland.top", transportB.getJSONObject("headers").getString("Host"))
        assertEquals("cubeland.top", outboundA.getJSONObject("tls").getString("server_name"))
        assertEquals(
            outboundA.getJSONObject("tls").getString("server_name"),
            outboundB.getJSONObject("tls").getString("server_name")
        )
        assertTrue(transportA.has("type"))
        assertEquals("ws", transportB.getString("type"))
    }
}
