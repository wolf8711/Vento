package com.vento.vpn.platform

import com.vento.vpn.core.profile.SubscriptionFetchResult
import com.vento.vpn.core.profile.SubscriptionImportPipeline
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SubscriptionRequestIdentityTest {
    @Test
    fun everyFormatAndOldAgentUsesOnlyVentoIdentity() {
        val actual = SubscriptionRequestIdentity.nativeAgent()
        assertTrue(actual.startsWith("Vento/"))
        assertEquals(listOf(actual), SubscriptionRequestIdentity.userAgentOptions().map { it.value })
        val modes = SubscriptionRequestIdentity.sourceOptions().map { it.value } +
            listOf("@compare", "Happ/4.13.0", "INCY/4.0.8/android", "sing-box/1.14.7")
        modes.forEach { mode ->
            val headers = SubscriptionRequestIdentity.formatHeaders(mode)
            assertEquals(actual, headers["User-Agent"])
            assertTrue(headers.keys.none { it.equals("x-client", true) })
            assertTrue(SubscriptionRequestIdentity.candidates(mode).all {
                SubscriptionRequestIdentity.formatHeaders(it.value)["User-Agent"] == actual
            })
        }
    }

    @Test fun explicitFormatRoutesKeepOriginalOriginAndEncodedSubscriptionToken() {
        val url = "https://sub.example/sub/abc%2Fdef?token=abc%2Bdef&v=1"
        assertEquals(url, SubscriptionRequestIdentity.formatUrl(url, "@vento"))
        assertEquals("https://sub.example/sub/abc%2Fdef/json?token=abc%2Bdef&v=1",
            SubscriptionRequestIdentity.formatUrl(url, "@json"))
        assertEquals("https://sub.example/sub/abc%2Fdef/singbox?token=abc%2Bdef&v=1",
            SubscriptionRequestIdentity.formatUrl(SubscriptionRequestIdentity.formatUrl(url, "@json"), "@singbox"))
        assertEquals("https://sub.example/sub/abc%2Fdef/mihomo?token=abc%2Bdef&v=1",
            SubscriptionRequestIdentity.formatUrl(url, "@mihomo"))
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
        assertTrue(result.counts.contains("Как у провайдера: 13"))
        assertTrue(result.counts.contains("Xray JSON: 22"))
        assertEquals("LTE 22", result.parsed.entries.last().second.name)
        assertTrue(result.parsed.entries.all { it.second.server.startsWith("edge") })
    }

    @Test fun countsValidatedNodesAndKeepsFirstOnTie() {
        val result = SubscriptionRequestIdentity.choose(auto, 0, { option ->
            response(links(8) + "\nsnell://ignored\nsocks5://host1.example:1080#Copy", option.label)
        }, { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) })
        assertEquals(auto.first().label, result.fetched.title)
        assertEquals(8, result.parsed.entries.size)
        assertEquals(1, result.parsed.linkStats?.duplicates)
        assertEquals(1, result.parsed.linkStats?.rejected)
        assertTrue(!result.counts.contains("example"))
    }

    @Test fun nativeJsonCanRecoverThirtySixNodesAndManualChoiceIsSingle() {
        val result = SubscriptionRequestIdentity.choose(auto, 8, { option ->
            response(links(if (option.value == "@json") 36 else 8))
        }, { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) })
        assertEquals(36, result.parsed.entries.size)
        assertEquals("@json", result.winner)
        assertEquals(1, SubscriptionRequestIdentity.candidates(result.winner).size)
        assertTrue(auto.all { it.value.startsWith("@") })
    }

    @Test fun optionalUnavailableFormatCanTryNextButDeviceDenialCannot() {
        var requests = 0
        val result = SubscriptionRequestIdentity.choose(auto, 13, { option ->
            requests++
            when (option.value) {
                "@json" -> throw com.vento.vpn.core.profile.SubscriptionHttpException(404, "Not found")
                "@singbox" -> response(links(31))
                else -> response(links(13))
            }
        }, { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) })
        assertEquals(31, result.parsed.entries.size)
        assertEquals(4, requests)
        requests = 0
        assertThrows(IllegalStateException::class.java) {
            SubscriptionRequestIdentity.choose(auto, 31, {
                if (++requests == 1) response(links(13))
                else throw com.vento.vpn.core.profile.SubscriptionHttpException(404, "Device limit", true)
            }, { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) })
        }
        assertEquals(2, requests)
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
        assertEquals(4, requests)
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

    @Test fun sameEndpointsPreferNativeFeedThatKeepsMobileLabels() {
        val plain = links(4).replace("#Node 1", "#Netherlands").replace("#Node 2", "#Germany")
            .replace("#Node 3", "#Japan").replace("#Node 4", "#France")
        val titled = plain.replace("#Germany", "#LTE Germany").replace("#France", "#LTE France")
        val result = SubscriptionRequestIdentity.choose(auto, 4, { option ->
            response(if (option.value == "@json") titled else plain)
        }, { fetched, _ -> SubscriptionImportPipeline.parseDetailed(fetched.payload) })
        assertEquals("@json", result.winner)
        assertEquals(4, result.parsed.entries.size)
        assertEquals(listOf("Netherlands", "LTE Germany", "Japan", "LTE France"), result.parsed.entries.map { it.second.name })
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
        assertEquals(auto[1].value, result.winner)
        assertEquals(20, choose(links(20)).parsed.entries.size)
        assertTrue(choose(links(20)).parsed.groups.isEmpty())
    }
    @Test fun completeLogicalJsonPublicationsWinEvenWhenPhysicalCountsDiffer() {
        val plain = "socks5://a.example:1080#AUTO%20Fast\nsocks5://b.example:1080#AUTO%20Games\nsocks5://c.example:1080#Austria"
        // Two logical groups share a physical endpoint. All names still exist.
        val json = """{"outbounds":[{"type":"urltest","tag":"AUTO Fast","outbounds":["proxy1"]},
            {"type":"urltest","tag":"AUTO Games","outbounds":["proxy1"]},
            {"type":"socks","tag":"proxy1","server":"a.example","server_port":1080},
            {"type":"socks","tag":"Austria","server":"c.example","server_port":1080}]}"""
        val result = SubscriptionRequestIdentity.choose(auto, 3, { option -> response(if (option.value == "@json") json else plain) },
            { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) }, previousLabels = mapOf("AUTO Fast" to 1, "AUTO Games" to 1, "Austria" to 1))
        assertEquals("@json", result.winner)
        assertEquals(2, result.parsed.entries.size)
        assertEquals(2, result.parsed.groups.size)
        SubscriptionRequestIdentity.checkReplacement(3, "@vento", false, result,
            previousLabels = mapOf("AUTO Fast" to 1, "AUTO Games" to 1, "Austria" to 1))
    }

    @Test fun cachedResponseLosingAutoDoesNotTriggerMoreProviderRequestsOrOverwrite() {
        var calls = 0
        val result = SubscriptionRequestIdentity.choose(auto, 2, { calls++; response(links(3)) },
            { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) }, reuseFirst = true, previousGroups = 2)
        assertEquals(1, calls)
        assertThrows(IllegalStateException::class.java) {
            SubscriptionRequestIdentity.checkReplacement(2, result.winner, false, result, previousGroups = 2)
        }
    }

    @Test fun realAutomaticGroupOutranksMoreSingleNodeDocumentWrappersAtEqualPhysicalCoverage() {
        fun xrayDoc(name: String, host: String) = """{"remarks":"$name","outbounds":[{"protocol":"socks","tag":"proxy",
            "settings":{"servers":[{"address":"$host","port":1080}]}}]}"""
        val docs = "[${xrayDoc("Austria", "a.example")},${xrayDoc("France", "b.example")}]"
        val grouped = """{"outbounds":[{"type":"urltest","tag":"AUTO Fast","outbounds":["a","b"]},
            {"type":"socks","tag":"a","server":"a.example","server_port":1080},
            {"type":"socks","tag":"b","server":"b.example","server_port":1080}]}"""
        val result = SubscriptionRequestIdentity.choose(auto, 2, { option -> response(if (option.value == "@singbox") grouped else docs) },
            { body, _ -> SubscriptionImportPipeline.parseDetailed(body.payload) })
        assertEquals("@singbox", result.winner)
        assertEquals("AUTO Fast", result.parsed.groups.single().name)
    }
    @Test fun cachedSameCountResponseLosingProviderLabelsRechecksAlternatives() {
        var requests = 0
        val plain = links(2).replace("Node 1", "Germany").replace("Node 2", "France")
        val titled = plain.replace("#Germany", "#LTE Germany")
        val result = SubscriptionRequestIdentity.choose(auto, 2, { option ->
            requests++
            response(if (option == auto.first()) plain else titled)
        }, { fetched, _ -> SubscriptionImportPipeline.parseDetailed(fetched.payload) },
            reuseFirst = true, previousLabels = mapOf("LTE Germany" to 1, "France" to 1))
        assertEquals(4, requests)
        assertEquals("@json", result.winner)
        assertEquals(listOf("LTE Germany", "France"), result.parsed.entries.map { it.second.name })
    }

    @Test fun legitimateProviderRenameIsAcceptedWhenAllNativeFormatsChanged() {
        var requests = 0
        val renamed = links(2).replace("Node 1", "Region A").replace("Node 2", "Region B")
        val previousLabels = mapOf("Node 1" to 1, "Node 2" to 1)
        val result = SubscriptionRequestIdentity.choose(auto, 2, { _ ->
            requests++
            response(renamed)
        }, { fetched, _ -> SubscriptionImportPipeline.parseDetailed(fetched.payload) },
            reuseFirst = true, previousLabels = previousLabels)
        assertEquals(4, requests)
        assertEquals(listOf("Region A", "Region B"), result.parsed.entries.map { it.second.name })
        SubscriptionRequestIdentity.checkReplacement(2, result.winner, false, result, previousLabels = previousLabels)
    }
}
