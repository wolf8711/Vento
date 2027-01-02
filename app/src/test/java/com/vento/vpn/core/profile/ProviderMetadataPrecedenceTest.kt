package com.vento.vpn.core.profile

import okhttp3.Headers
import org.junit.Assert.*
import org.junit.Test

class ProviderMetadataPrecedenceTest {
    private val client = VlessSubscriptionClient()
    private val body = """
        #support-email: previous@example.org
        #sort-order: alphabet
        #subscription-userinfo: upload=1;download=2;total=100;expire=1800000000
    """.trimIndent()

    @Test fun absentHeadersAllowInlineAndPresentHeadersWin() {
        val inline = client.metadataFromPayload(body)
        assertEquals("previous@example.org", inline.supportEmail)
        assertEquals(1, inline.providerSortMode)
        val updated = client.metadataFromPayload(body, Headers.Builder()
            .add("support-email", "new@example.org")
            .add("sort-order", "ping").build())
        assertEquals("new@example.org", updated.supportEmail)
        assertEquals(2, updated.providerSortMode)
        val alias = client.metadataFromPayload(body, Headers.Builder()
            .add("subscriptions-sort-type", "none").build())
        assertEquals(0, alias.providerSortMode)
        assertEquals("previous@example.org", alias.supportEmail)
    }

    @Test fun outerProviderEnvelopeWinsWithoutLosingNestedServerRows() {
        val first = "vless://123e4567-e89b-12d3-a456-426614174000@first.example:443?security=tls#First"
        val second = "vless://123e4567-e89b-12d3-a456-426614174000@second.example:443?security=tls#Second"
        val inner = "#profile-title: Old label\n#sort-order: alphabet\n#support-email: old@example.org\n$first\n$second"
        val encoded = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(inner.toByteArray())
        val outer = "  #profile-title: Current label\n#sort-order: ping\n#support-email: current@example.org\n$encoded"
        val doubleWrapped = java.util.Base64.getEncoder().encodeToString(outer.toByteArray())
        for (payload in listOf(outer, doubleWrapped)) {
            val parsed = VpnSubscriptionParser.parseDetailed(payload)
            assertEquals(listOf("First", "Second"), parsed.entries.map { it.second.name })
            assertEquals("Current label", parsed.metadata["profile-title"])
            val display = client.metadataFromPayload(payload)
            assertEquals("Current label", display.title)
            assertEquals("current@example.org", display.supportEmail)
            assertEquals(2, display.providerSortMode)
        }
    }

    @Test fun explicitBlankOrMalformedHeaderWithdrawsInlineDirective() {
        for ((mail, sort) in listOf("" to "", "bad\u0040" to "unknown", "x".repeat(2049) to "x".repeat(2049))) {
            val result = client.metadataFromPayload(body, Headers.Builder()
                .add("support-email", mail).add("sort-order", sort)
                .add("subscriptions-sort-type", "ping").build())
            assertNull(result.supportEmail)
            assertNull(result.providerSortMode)
            assertEquals(100L, result.totalBytes)
            assertEquals(1800000000L, result.expiresAtEpochSeconds)
        }
        val other = client.metadataFromPayload(body)
        assertEquals("previous@example.org", other.supportEmail)
        assertEquals(1, other.providerSortMode)
    }
}
