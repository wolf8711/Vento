package com.vento.vpn.core.protocol.vless

import com.vento.vpn.core.profile.VlessUriParser
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VlessSingBoxConfigFingerprintTest {
    private val uuid = "123e4567-e89b-12d3-a456-426614174000"

    @Test
    fun unsupportedXrayUnsafeFingerprintFallsBackToCoreDefault() {
        val profile = VlessUriParser.parse(
            "vless://$uuid@example.com:443?security=tls&sni=cdn.example.com&fp=unsafe"
        )

        val config = VlessSingBoxConfig.create(profile)

        assertFalse(config.contains("\"fingerprint\":\"unsafe\""))
        assertFalse(config.contains("\"utls\""))
    }

    @Test
    fun supportedFingerprintIsPreserved() {
        val profile = VlessUriParser.parse(
            "vless://$uuid@example.com:443?security=tls&sni=cdn.example.com&fp=chrome"
        )

        val config = VlessSingBoxConfig.create(profile)

        assertTrue(config.contains("\"fingerprint\":\"chrome\""))
    }
    @Test
    fun httpTransportIsMappedToSingBoxHttpTransport() {
        val profile = VlessUriParser.parse(
            "vless://$uuid@example.com:443?type=http&security=tls&path=%2Fh2&host=cdn.example.com"
        )
        val config = org.json.JSONObject(VlessSingBoxConfig.create(profile))
        val outbound = config.getJSONArray("outbounds").getJSONObject(0)
        val transport = outbound.getJSONObject("transport")
        assertTrue(transport.getString("type") == "http")
        assertTrue(transport.getString("path") == "/h2")
        assertTrue(transport.getJSONArray("host").getString(0) == "cdn.example.com")
    }

    @Test
    fun xrayXmuxCamelCaseIsNormalizedWhenExtraContainsJsonObject() {
        val profile = VlessUriParser.parse(
            "vless://$uuid@example.com:443?type=xhttp&security=tls&sni=cdn.example.com"
        ).copy(xhttpExtra = """{"xmux":{"maxConcurrency":"1-4","hMaxRequestTimes":"10-20"}}""")
        val config = VlessSingBoxConfig.create(profile)
        assertTrue(config.contains("\"max_concurrency\":\"1-4\""))
        assertTrue(config.contains("\"h_max_request_times\":\"10-20\""))
        assertFalse(config.contains("maxConcurrency"))
        assertFalse(config.contains("hMaxRequestTimes"))
    }

    @Test
    fun xrayXmuxJsonStringIsParsedAndNormalized() {
        val profile = VlessUriParser.parse(
            "vless://$uuid@example.com:443?type=xhttp&security=tls&sni=cdn.example.com"
        ).copy(xhttpExtra = """{"xmux":"{\"maxConcurrency\":\"1-4\"}"}""")
        val config = VlessSingBoxConfig.create(profile)
        assertTrue(config.contains("\"max_concurrency\":\"1-4\""))
        assertFalse(config.contains("maxConcurrency"))
    }

}
