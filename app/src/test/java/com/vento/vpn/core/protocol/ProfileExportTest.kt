package com.vento.vpn.core.protocol

import com.vento.vpn.core.profile.*
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class ProfileExportTest {
    @Test fun uniqueTagsPreserveEveryServerOnReimport() {
        val profiles = listOf("one", "two", "three").mapIndexed { i, host ->
            val title = if (i == 2) "direct" else "Europe"
            VpnShareLinkParser.parse("vless://123e4567-e89b-12d3-a456-426614174000@$host.example:443?security=tls#$title")
        }
        val text = exportProfileJson(profiles)
        val outbounds = JSONObject(text).getJSONArray("outbounds")
        val tags = (0 until outbounds.length()).map { outbounds.getJSONObject(it).getString("tag") }
        assertEquals(listOf("Europe", "Europe (2)", "direct (2)", "direct"), tags)
        val parsed = VpnSubscriptionParser.parseDetailed(text)
        assertEquals(profiles.map { it.server }.toSet(), parsed.entries.map { it.second.server }.toSet())
    }
}
