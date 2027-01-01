package com.vento.vpn.platform

/** Persisted state is not proof of a running Android service after an APK update or process death. */
internal data class RecoveredVpnState(val state: String, val desired: Boolean)

internal fun recoverVpnState(
    state: String,
    desired: Boolean,
    serviceLive: Boolean
): RecoveredVpnState {
    val active = state in setOf("connecting", "connected", "tun_ready", "stopping")
    return when {
        !serviceLive && active -> RecoveredVpnState("disconnected", false)
        state == "failed" || !serviceLive -> RecoveredVpnState(state, false)
        else -> RecoveredVpnState(state, desired)
    }
}

/** A terminal failed attempt must never reserve the native core for a dead tunnel. */
internal fun vpnBlocksHeadlessProbe(state: String, desired: Boolean, serviceLive: Boolean): Boolean {
    val recovered = recoverVpnState(state, desired, serviceLive)
    return recovered.state in setOf("connecting", "connected", "tun_ready", "stopping") || recovered.desired
}

/** A UI status event is a hint, not an ordered command. The service persists
 * the complete state before broadcasting; duplicate/late hints must not
 * overwrite the user's immediate optimistic command feedback. */
internal data class PersistedVpnUiStatus(val state: String, val message: String, val updatedAt: Long)

internal class VpnUiStatusObserver {
    private var lastApplied: PersistedVpnUiStatus? = null
    fun accept(snapshot: PersistedVpnUiStatus): PersistedVpnUiStatus? {
        if (snapshot == lastApplied) return null
        lastApplied = snapshot
        return snapshot
    }
}

/** UI may report a command rejected before service dispatch, but never replace
 * the state of a running, queued or still-desired connection. */
internal fun canRecordUnstartedCommandFailure(state: String, desired: Boolean, serviceLive: Boolean): Boolean =
    !serviceLive && !desired && state in setOf("disconnected", "failed")
