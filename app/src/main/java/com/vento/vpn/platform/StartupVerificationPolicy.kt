package com.vento.vpn.platform

import com.vento.vpn.core.routing.AppRoutingMode

/** A launched manual TUN may remain active without internet proof; AUTO may not. */
internal fun acceptStartedTun(requireVerified: Boolean, verified: Boolean): Boolean =
    verified || !requireVerified

/** Never send a default/physical diagnostic request for an app excluded from its own VPN. */
internal fun probeAppExcluded(mode: AppRoutingMode, selected: Set<String>, ownPackage: String): Boolean =
    when (mode) {
        AppRoutingMode.ALL -> false
        AppRoutingMode.INCLUDE -> ownPackage !in selected
        AppRoutingMode.EXCLUDE -> ownPackage in selected
    }
