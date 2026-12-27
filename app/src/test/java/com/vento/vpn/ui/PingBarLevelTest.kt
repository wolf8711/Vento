package com.vento.vpn.ui

import org.junit.Assert.assertEquals
import org.junit.Test

class PingBarLevelTest {
    @Test fun labelsDistinguishNotMeasuredTcpAndRealProxyChecks() {
        assertEquals("Не проверен", pingDisplayLabel(null))
        assertEquals("UDP · нужен URLTest", pingDisplayLabel("UDP · TCP не применяется"))
        assertEquals("Нет ответа · TCP", pingDisplayLabel("— · TCP"))
        assertEquals("Нет ответа · DNS", pingDisplayLabel("Нет ответа · DNS"))
        assertEquals("81 мс · TCP", pingDisplayLabel("81 мс · TCP"))
        assertEquals("95 мс · URLTest", pingDisplayLabel("95 мс · URLTest OK"))
        assertEquals("Нет ответа · URLTest", pingDisplayLabel("Нет ответа · URLTest"))
        assertEquals("UDP · TCP не применяется", listPingMeasurement("— · TCP", null, true))
        assertEquals("95 мс · URLTest OK", listPingMeasurement("UDP · TCP не применяется", "95 мс · URLTest OK", true))
        assertEquals("Нет ответа · URLTest", listPingMeasurement("UDP", "Нет ответа · timeout", true))
        assertEquals("81 мс · TCP", listPingMeasurement("81 мс · TCP", "95 мс · URLTest OK", false))
    }

    @Test fun preservesSignalTiersAndUnsupportedUdp() {
        val cases = listOf(
            null to 0, "" to 0, "UDP" to 0, "Ошибка" to 1, "unknown" to 1,
            "80 мс · TCP" to 4, "81 мс · TCP" to 3, "150 мс" to 3,
            "151 мс" to 2, "250 мс" to 2, "251 мс" to 1, "600 мс" to 1
        )
        cases.forEach { (value, level) -> assertEquals("value=$value", level, pingBarLevel(value)) }
    }
    @Test fun automaticGroupShowsMeasuredMemberMinimumNotFabricatedProxySuccess() {
        assertEquals(null, bestGroupMemberPing(listOf(null, "Нет ответа · TCP", "UDP · TCP не применяется")))
        assertEquals("70 мс · TCP", bestGroupMemberPing(listOf("100 мс · TCP", "70 мс · TCP", "20 мс · URLTest OK")))
        assertEquals("90 мс · URLTest OK", bestGroupMemberPing(listOf("90 мс · URLTest OK", "110 мс · URLTest OK")))
        assertEquals("40 мс · GET", bestGroupMemberPing(listOf("80 мс · GET", "40 мс · GET")))
    }
}
