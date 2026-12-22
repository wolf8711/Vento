package com.vento.vpn.ui

import org.junit.Assert.assertEquals
import org.junit.Test

class PingBarLevelTest {
    @Test fun preservesSignalTiersAndUnsupportedUdp() {
        val cases = listOf(
            null to 0, "" to 0, "UDP" to 0, "Ошибка" to 1, "unknown" to 1,
            "80 мс · TCP" to 4, "81 мс · TCP" to 3, "150 мс" to 3,
            "151 мс" to 2, "250 мс" to 2, "251 мс" to 1, "600 мс" to 1
        )
        cases.forEach { (value, level) -> assertEquals("value=$value", level, pingBarLevel(value)) }
    }
}
