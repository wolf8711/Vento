package com.vento.vpn.core.profile

import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Test

class ProfileIdentityEncodingPerformanceTest {
    @Test fun optimizedHexIsIdenticalToOriginalEncoding() {
        listOf("", "abc", "пароль", "a|#;", "🙂", "\u0000").forEach { input ->
            val old = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
            assertEquals(old, sha256ProfileHex(input))
        }
    }

    @Test fun renamedProfileKeepsSameIdentityAndDifferentEndpointDoesNot() {
        val first = Hysteria2Profile("test-secret", "a.example", 443, "first", null, null, null, null, false, emptyList())
        assertEquals(first.identity, first.copy(name = "other title").identity)
        org.junit.Assert.assertNotEquals(first.identity, first.copy(server = "b.example").identity)
    }
}
