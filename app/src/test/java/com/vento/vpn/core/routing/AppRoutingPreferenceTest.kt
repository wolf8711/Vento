package com.vento.vpn.core.routing

import com.vento.vpn.core.profile.VpnShareLinkParser
import com.vento.vpn.core.protocol.ProtocolSingBoxConfig
import org.junit.Assert.*
import org.junit.Test

class AppRoutingPreferenceTest {
    @Test fun legacyAndValidPolicyArePreserved() {
        assertEquals(AppRoutingSettings(), AppRoutingStore.decode(emptyMap<String, Any>()))
        val decoded = AppRoutingStore.decode(mapOf(
            "mode" to "INCLUDE", "packages" to setOf("com.example.missing"),
            "direct_cidrs" to "192.0.2.0/24", "proxy_cidrs" to "2001:db8::/32"
        ))
        assertTrue(decoded.valid)
        assertEquals(AppRoutingMode.INCLUDE, decoded.mode)
        assertEquals(setOf("com.example.missing"), decoded.packages)
        assertEquals(listOf("192.0.2.0/24"), decoded.directCidrs)
        assertEquals(listOf("2001:db8::/32"), decoded.proxyCidrs)
    }

    @Test fun noSilentPolicyDowngradeForCorruptFields() {
        val invalid = listOf(
            mapOf("mode" to "future-mode"), mapOf("mode" to 1), mapOf("mode" to null),
            mapOf("packages" to listOf("com.example.one")), mapOf("packages" to setOf(7)),
            mapOf("packages" to setOf(" com.example.one")),
            mapOf("direct_cidrs" to "192.0.2.0/24\ninvalid"),
            mapOf("proxy_cidrs" to 123), mapOf("proxy_cidrs" to "198.51.100.0/99")
        )
        invalid.forEach { raw ->
            val decoded = AppRoutingStore.decode(raw)
            assertFalse(decoded.valid)
            val failure = runCatching { decoded.requireValid() }.exceptionOrNull()
            assertEquals("Повреждены правила маршрутизации VPN. Проверьте настройки.", failure?.message)
        }
    }

    @Test fun nativeConfigRejectsInvalidSnapshotBeforeConstruction() {
        val profile = VpnShareLinkParser.parse("vless://123e4567-e89b-12d3-a456-426614174000@fixture.invalid:443?security=tls&type=tcp#fixture")
        val invalid = AppRoutingStore.decode(mapOf("mode" to "bad"))
        for (fullRoute in listOf(false, true)) {
            val failure = runCatching { ProtocolSingBoxConfig.create(profile, fullRoute, invalid) }.exceptionOrNull()
            assertEquals("Повреждены правила маршрутизации VPN. Проверьте настройки.", failure?.message)
        }
    }
}
