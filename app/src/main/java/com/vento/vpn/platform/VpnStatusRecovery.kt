package com.vento.vpn.platform

/** Persisted state is not proof of a running Android service after an APK update or process death. */
internal data class RecoveredVpnState(val state: String, val desired: Boolean)

internal fun recoverVpnState(
    state: String,
    desired: Boolean,
    serviceLive: Boolean
): RecoveredVpnState {
    val active = state in setOf("connecting", "connected", "stopping")
    return when {
        !serviceLive && active -> RecoveredVpnState("disconnected", false)
        state == "failed" || !serviceLive -> RecoveredVpnState(state, false)
        else -> RecoveredVpnState(state, desired)
    }
}

/** A terminal failed attempt must never reserve the native core for a dead tunnel. */
internal fun vpnBlocksHeadlessProbe(state: String, desired: Boolean, serviceLive: Boolean): Boolean {
    val recovered = recoverVpnState(state, desired, serviceLive)
    return recovered.state in setOf("connecting", "connected", "stopping") || recovered.desired
}
