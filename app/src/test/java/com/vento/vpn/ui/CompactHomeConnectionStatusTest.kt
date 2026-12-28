package com.vento.vpn.ui

import com.vento.vpn.platform.TransitionProtection
import com.vento.vpn.platform.VentoVpnService
import org.junit.Assert.*
import org.junit.Test

class CompactHomeConnectionStatusTest {
    @Test fun activeUnverifiedIsNotPresentedAsVerified() {
        val summary = homeConnectionSummary(VentoVpnService.STATUS_TUN_READY, "", false)
        assertEquals("HTTPS не подтверждён", summary.title)
        assertTrue(summary.warning)
        assertEquals("HTTPS проверен", homeConnectionSummary(VentoVpnService.STATUS_CONNECTED, "", false).title)
    }

    @Test fun blockedSwitchAndFailedStatusAreNotHiddenByAuto() {
        val blocked = homeConnectionSummary(VentoVpnService.STATUS_CONNECTED,
            TransitionProtection.BLOCKED_MESSAGE, true)
        assertEquals("Смена запрещена", blocked.title)
        assertTrue(blocked.warning)
        assertEquals("Ошибка подключения", homeConnectionSummary(VentoVpnService.STATUS_FAILED, "", true).title)
    }

    @Test fun otherMessagesRemainAccessibleAndProgressIsCompact() {
        assertEquals("Есть сообщение", homeConnectionSummary(VentoVpnService.STATUS_DISCONNECTED,
            "Нет LTE-серверов", false).title)
        assertEquals("AUTO · поиск", homeConnectionSummary(VentoVpnService.STATUS_DISCONNECTED, "", true).title)
        assertEquals("", homeConnectionSummary(VentoVpnService.STATUS_DISCONNECTED, "", false).title)
    }
}
