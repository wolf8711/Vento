package com.vento.vpn.ui

import org.junit.Assert.assertEquals
import org.junit.Test

class VpnPermissionStageTest {
    @Test fun resultCannotChangeOwnersOrResurrectCanceledAuto() {
        for (approved in listOf(false, true)) {
            for (manual in listOf(false, true)) {
                for (auto in listOf(false, true)) {
                    assertEquals(VpnPermissionDisposition.IGNORE,
                        VpnPermissionStage.NONE.vpnResult(approved, manual, auto))
                    assertEquals(VpnPermissionDisposition.IGNORE,
                        VpnPermissionStage.MANUAL_NOTIFICATION.vpnResult(approved, manual, auto))
                    assertEquals(VpnPermissionDisposition.DISCARD,
                        VpnPermissionStage.CANCELED_AUTO_VPN.vpnResult(approved, manual, auto))
                    assertEquals(when {
                        !auto -> VpnPermissionDisposition.DISCARD
                        !approved -> VpnPermissionDisposition.DENIED
                        else -> VpnPermissionDisposition.START_AUTO
                    }, VpnPermissionStage.AUTO_VPN.vpnResult(approved, manual, auto))
                    assertEquals(when {
                        !manual -> VpnPermissionDisposition.DISCARD
                        !approved -> VpnPermissionDisposition.DENIED
                        else -> VpnPermissionDisposition.START_MANUAL
                    }, VpnPermissionStage.MANUAL_VPN.vpnResult(approved, manual, auto))
                }
            }
        }
    }
}
