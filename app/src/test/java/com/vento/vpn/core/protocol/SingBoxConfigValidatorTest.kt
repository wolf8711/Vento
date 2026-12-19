package com.vento.vpn.core.protocol

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SingBoxConfigValidatorTest {
    @Test
    fun rejectsEmpty() {
        assertFalse(SingBoxConfigValidator.validate("").ok)
        assertFalse(SingBoxConfigValidator.validate("{}").ok)
    }

    @Test
    fun rejectsInvalidJson() {
        assertFalse(SingBoxConfigValidator.validate("{not-json").ok)
    }

    @Test
    fun acceptsMinimalProxyOutbound() {
        val json = """
            {"outbounds":[{"type":"vless","tag":"proxy","server":"example.com","server_port":443,"uuid":"00000000-0000-4000-8000-000000000000"}]}
        """.trimIndent()
        assertTrue(SingBoxConfigValidator.validate(json).ok)
        SingBoxConfigValidator.requireValid(json)
    }

    @Test
    fun rejectsMissingProxy() {
        val json = """{"outbounds":[{"type":"direct","tag":"direct"}]}"""
        assertFalse(SingBoxConfigValidator.validate(json).ok)
    }

    @Test
    fun rejectsProxyOutboundWithoutTag() {
        val json = """{"outbounds":[{"type":"vless","server":"example.com","server_port":443}]}"""
        assertFalse(SingBoxConfigValidator.validate(json).ok)
        assertTrue(runCatching { SingBoxConfigValidator.requireValid(json) }.isFailure)
    }

    @Test
    fun rejectsNonObjectProxyEntries() {
        val json = """{"outbounds":["not-an-object"]}"""
        assertFalse(SingBoxConfigValidator.validate(json).ok)
    }

    @Test
    fun requireValidThrowsForMalformedJson() {
        assertTrue(runCatching { SingBoxConfigValidator.requireValid("{not-json") }.isFailure)
    }

    @Test
    fun requireValidThrowsWhenProxyIsMissing() {
        val json = """{"outbounds":[{"type":"direct","tag":"direct"}]}"""
        assertTrue(runCatching { SingBoxConfigValidator.requireValid(json) }.isFailure)
    }
}
