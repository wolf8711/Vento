package com.vento.vpn.platform

import com.vento.vpn.core.profile.SubscriptionFetchResult
import com.vento.vpn.core.profile.SubscriptionImportPipeline
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SubscriptionRequestIdentityTest {
    @Test
    fun offersCurrentProviderCompatibleUserAgents() {
        val values = SubscriptionRequestIdentity.userAgentOptions().map { it.value }

        assertTrue(values.contains("INCY/4.0.8/android"))
        assertTrue(values.contains("mihomo/1.19.35"))
    }

    private fun response(payload: String, title: String = "source") = SubscriptionFetchResult(
        payload = payload, title = title, uploadBytes = null, downloadBytes = null, totalBytes = null,
        expiresAtEpochSeconds = null, description = null, supportUrl = null, webPageUrl = null,
        renewUrl = null, updateIntervalHours = null
    )

    private fun links(count: Int) = (1..count).joinToString("\n") { "socks5://host$it.example:1080#Node $it" }

    private val auto = SubscriptionRequestIdentity.candidates(SubscriptionRequestIdentity.sourceOptions().first().value)

    @Test fun comparesParsedResponsesAndNeverCombinesSources() {
        val plain = links(13) + "\nsocks5://host1.example:1080#Alias"
        val base64 = java.util.Base64.getEncoder().encodeToString(plain.toByteArray())
        val json = (1..22).joinToString(",", """{"outbounds":[""", "]}") {
            """{"type":"socks","tag":"LTE $it","server":"edge$it.example","server_port":1080}"""
        }
        val result = SubscriptionRequestIdentity.choose(auto, 13, { option ->
            if (option == auto.first()) response(base64, "small") else response(json, "full")
        }, { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) })
        assertEquals(22, result.parsed.entries.size)
        assertEquals("full", result.fetched.title)
        assertEquals("Vento: 13 · sing-box: 22", result.counts)
        assertEquals("LTE 22", result.parsed.entries.last().second.name)
        assertTrue(result.parsed.entries.all { it.second.server.startsWith("edge") })
    }

    @Test fun countsValidatedNodesAndKeepsFirstOnTie() {
        val result = SubscriptionRequestIdentity.choose(auto, 0, { option ->
            response(links(8) + "\nsnell://ignored\nsocks5://host1.example:1080#Copy", option.label)
        }, { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) })
        assertEquals("Vento", result.fetched.title)
        assertEquals(8, result.parsed.entries.size)
        assertEquals(1, result.parsed.linkStats?.duplicates)
        assertEquals(1, result.parsed.linkStats?.rejected)
        assertTrue(!result.counts.contains("example"))
    }

    @Test fun expandedComparisonCanRecoverThirtySixNodesAndManualChoiceIsSingle() {
        val options = SubscriptionRequestIdentity.candidates(SubscriptionRequestIdentity.sourceOptions()[1].value)
        val result = SubscriptionRequestIdentity.choose(options, 8, { option ->
            response(links(if (option.value.startsWith("INCY/")) 36 else 8))
        }, { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) })
        assertEquals(36, result.parsed.entries.size)
        assertEquals(1, SubscriptionRequestIdentity.candidates(result.winner).size)
        assertTrue(auto.none { it.value.startsWith("INCY/") || it.value.startsWith("Happ/") })
    }

    @Test fun failedAlternateNeverShrinksPreviousListAndDenialIsNotRetried() {
        var requests = 0
        assertThrows(IllegalStateException::class.java) {
            SubscriptionRequestIdentity.choose(auto, 36, {
                if (++requests == 1) response(links(8)) else error("timeout")
            }, { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) })
        }
        assertEquals(2, requests)
        requests = 0
        assertThrows(IllegalStateException::class.java) {
            SubscriptionRequestIdentity.choose(auto, 0, { requests++; error("HTTP 429") },
                { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) })
        }
        assertEquals(1, requests)
    }

    @Test fun scheduledRefreshRechecksAlternativesOnlyIfCachedFormatShrinks() {
        var requests = 0
        fun refresh(size: Int) = SubscriptionRequestIdentity.choose(auto, 22, { option ->
            requests++
            response(links(if (option == auto.first()) size else 22)).copy(deviceLimitMessage = "3")
        }, { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) }, reuseFirst = true)

        assertEquals(22, refresh(22).parsed.entries.size)
        assertEquals(1, requests)
        requests = 0
        assertEquals(22, refresh(13).parsed.entries.size)
        assertEquals(2, requests)
    }

    @Test fun deviceLimitDoesNotReplaceSubscriptionWithNoticeNode() {
        var requests = 0
        assertThrows(IllegalStateException::class.java) {
            SubscriptionRequestIdentity.choose(auto, 22, {
                requests++
                response(links(1)).copy(deviceLimitMessage = "Достигнут лимит устройств")
            }, { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) })
        }
        assertEquals(1, requests)
    }

    @Test fun changingFormatCannotReplaceThirtyOneServersWithNine() {
        val small = SubscriptionRequestIdentity.choose(auto, 31, { response(links(9)) },
            { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) })
        assertThrows(IllegalStateException::class.java) {
            SubscriptionRequestIdentity.checkReplacement(31, "Happ/4.13.0", true, small)
        }
        assertThrows(IllegalStateException::class.java) {
            SubscriptionRequestIdentity.checkReplacement(31, null, false, small)
        }
        SubscriptionRequestIdentity.checkReplacement(8, "Happ/4.13.0", true, small)
        SubscriptionRequestIdentity.checkReplacement(10, small.winner, false, small)
    }

    @Test fun equalCountPrefersProviderGroupsAndNeverSacrificesLargerList() {
        val plain = links(19)
        val outbounds = (1..19).joinToString(",") {
            """{"type":"socks","tag":"Node $it","server":"host$it.example","server_port":1080}"""
        }
        val grouped = """{"outbounds":[$outbounds,{"type":"selector","tag":"LTE","outbounds":["Node 1","Node 2"]}]}"""
        fun choose(body: String) = SubscriptionRequestIdentity.choose(auto, 19, { option ->
            response(if (option == auto.first()) body else grouped)
        }, { fetched, _ -> SubscriptionImportPipeline.parseDetailed(fetched.payload) })
        val result = choose(plain)
        assertEquals(19, result.parsed.entries.size)
        assertEquals("LTE", result.parsed.groups.single().name)
        assertEquals(auto.last().value, result.winner)
        assertEquals(20, choose(links(20)).parsed.entries.size)
        assertTrue(choose(links(20)).parsed.groups.isEmpty())
    }
}
