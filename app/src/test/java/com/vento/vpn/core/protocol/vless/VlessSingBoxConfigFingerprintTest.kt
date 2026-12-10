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
}
