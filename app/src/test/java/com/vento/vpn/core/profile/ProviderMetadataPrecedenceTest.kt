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
