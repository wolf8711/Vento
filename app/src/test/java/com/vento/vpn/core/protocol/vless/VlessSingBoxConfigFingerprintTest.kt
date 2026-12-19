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
    fun visionIsRejectedForWebSocketEvenWhenProfileWasConstructedDirectly() {
        val profile = VlessUriParser.parse(
            "vless://$uuid@example.com:443?type=ws&security=tls"
        ).copy(flow = "xtls-rprx-vision")
        val error = runCatching { VlessSingBoxConfig.create(profile) }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
        assertTrue(error?.message.orEmpty().contains("только с TCP/raw"))
    }

    @Test
    fun malformedXhttpExtraIsRejectedInsteadOfSilentlyDropped() {
        val profile = VlessUriParser.parse(
            "vless://$uuid@example.com:443?type=xhttp&security=tls"
        ).copy(xhttpExtra = "{not-json}")
        val error = runCatching { VlessSingBoxConfig.create(profile) }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
        assertTrue(error?.message.orEmpty().contains("XHTTP extra"))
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
