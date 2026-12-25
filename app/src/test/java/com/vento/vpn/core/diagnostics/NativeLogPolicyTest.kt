package com.vento.vpn.core.diagnostics

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class NativeLogPolicyTest {
    @Test fun warningModeAndDiagnosticModeOnlyChangeLogLevel() {
        val raw = """{"log":{"level":"debug","timestamp":true},"outbounds":[{"type":"direct","tag":"direct"}],"dns":{"strategy":"prefer_ipv4"},"route":{"final":"direct"}}"""
        val original = JSONObject(raw)
        val quiet = JSONObject(NativeLogPolicy.configure(raw, false))
        val detailed = JSONObject(NativeLogPolicy.configure(raw, true))
        assertEquals("warn", quiet.getJSONObject("log").getString("level"))
        assertEquals("debug", detailed.getJSONObject("log").getString("level"))
        assertTrue(quiet.getJSONObject("log").getBoolean("timestamp"))
        assertEquals(original.getJSONArray("outbounds").toString(), quiet.getJSONArray("outbounds").toString())
        assertEquals(original.getJSONObject("dns").toString(), quiet.getJSONObject("dns").toString())
        assertEquals(original.getJSONObject("route").toString(), quiet.getJSONObject("route").toString())
    }
}
