package com.vento.vpn.core.profile

import okhttp3.Headers
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class ProviderSupportEmailTest {
    private val payload = "vless://123e4567-e89b-12d3-a456-426614174000@server.example:443?security=tls#Server"
    @Test fun oneOrdinaryAddressOnly() {
        for (valid in listOf("support@example.org", "A.Name+help@EXAMPLE.org", "a@xn--bcher-kva.example")) {
            assertEquals(valid, safeProviderSupportEmail(valid))
        }
        for (invalid in listOf("", "a@b", "mailto:a@example.org", "a@example.org,b@example.org",
            "a..b@example.org", ".a@example.org", "a@-example.org", "a@example..org",
            "a@example.org?subject=x", "a@example.org\r\nb@example.org", "a@exa\u202Emple.org",
            "a@exa mple.org", "Имя <a@example.org>", "a@example.org\n")) {
            assertNull(invalid, safeProviderSupportEmail(invalid))
        }
    }
    @Test fun headerAndBodyMetadataPreserveSourceIdentity() {
        val client = VlessSubscriptionClient()
        val body = "#support-email: body@example.org\n$payload"
        val headers = Headers.Builder().add("SuPpOrT-EmAiL", "header@example.org").build()
        assertEquals("header@example.org", client.metadataFromPayload(body, headers).supportEmail)
        assertEquals("body@example.org", client.metadataFromPayload(body).supportEmail)
        val encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(body.toByteArray())
        assertEquals("body@example.org", client.metadataFromPayload(encoded).supportEmail)
        assertNull(client.metadataFromPayload(payload).supportEmail)
        assertNull(client.metadataFromPayload(body, Headers.Builder().add("support-email", "mailto:x@example.org").build()).supportEmail)
        assertEquals(1, VpnSubscriptionParser.parseDetailed(body).entries.size)
    }
}
