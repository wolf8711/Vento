package com.vento.vpn.ui

import com.vento.vpn.core.profile.*
import org.junit.Assert.*
import org.junit.Test

class ProviderListUiTest {
    @Test fun flagOnlyComesFromThePublishedName() {
        assertEquals(ProviderTitleParts("🇫🇮", "Финляндия #2"), providerTitleParts("🇫🇮 Финляндия #2"))
        assertEquals(ProviderTitleParts("🇪🇺", "🚀 Автовыбор · Самый быстрый"), providerTitleParts("🇪🇺 🚀 Автовыбор · Самый быстрый"))
        assertEquals(ProviderTitleParts(null, "Германия #1"), providerTitleParts("Германия #1"))
        assertEquals(ProviderTitleParts(null, "🇩🇪"), providerTitleParts("🇩🇪"))
    }

    @Test fun metadataIsActualProtocolTransportAndDocumentFormat() {
        val id = "123e4567-e89b-12d3-a456-426614174000"
        val vless = VpnShareLinkParser.parse("vless://$id@fixture.example:443?security=tls&type=ws#France")
        assertEquals("VLESS / WS / TLS", providerProtocolLine(vless))
        val document = SingBoxConfigImporter.Group("doc", "France", "xray-config:single", listOf(vless.identity), vless.identity)
        assertEquals("VLESS / WS / TLS / JSON", providerProtocolLine(vless, document))
        val hy = VpnShareLinkParser.parse("hysteria2://fixture@fixture.example:443#Finland")
        assertEquals("HYSTERIA2 / QUIC / TLS / JSON", providerProtocolLine(hy, document))
        val socks = VpnShareLinkParser.parse("socks5://fixture.example:1080#Node")
        assertEquals("SOCKS5 / TCP", providerProtocolLine(socks))
    }
    @Test fun providerCaptionIsVisibleAndMixedGroupDoesNotInheritAnArbitraryProtocol() {
        val profile = VpnShareLinkParser.parse("socks5://fixture.example:1080#Node")
        val group = SingBoxConfigImporter.Group("auto", "АВТО-[LTE]📈[X1-8]", "xray-balancer:leastPing",
            listOf(profile.identity, "other"), profile.identity, description = "Приоритет меньшего расхода")
        assertEquals("Приоритет меньшего расхода · JSON", providerRowSubtitle(profile, group, group.description))
        assertEquals("JSON", providerRowSubtitle(profile, group.copy(description = null), null))
        assertEquals("SOCKS5 / TCP", providerRowSubtitle(profile, null, null))
    }
}
