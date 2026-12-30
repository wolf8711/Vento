package com.vento.vpn.ui

/** The system ActivityResult launcher has exactly one owner until its result is consumed.
 *  In particular, a canceled AUTO request still owns the VPN dialog. */
internal enum class VpnPermissionStage {
    NONE, MANUAL_NOTIFICATION, MANUAL_VPN, AUTO_VPN, CANCELED_AUTO_VPN;

    fun vpnResult(approved: Boolean, hasManualTarget: Boolean, hasAutoScope: Boolean): VpnPermissionDisposition =
        when (this) {
            NONE, MANUAL_NOTIFICATION -> VpnPermissionDisposition.IGNORE
            CANCELED_AUTO_VPN -> VpnPermissionDisposition.DISCARD
            AUTO_VPN -> when {
                !hasAutoScope -> VpnPermissionDisposition.DISCARD
                !approved -> VpnPermissionDisposition.DENIED
                else -> VpnPermissionDisposition.START_AUTO
            }
            MANUAL_VPN -> when {
                !hasManualTarget -> VpnPermissionDisposition.DISCARD
                !approved -> VpnPermissionDisposition.DENIED
                else -> VpnPermissionDisposition.START_MANUAL
            }
        }
}

internal enum class VpnPermissionDisposition { IGNORE, DISCARD, DENIED, START_AUTO, START_MANUAL }
