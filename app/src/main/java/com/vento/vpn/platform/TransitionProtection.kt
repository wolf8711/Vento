package com.vento.vpn.platform

import android.content.Context

/**
 * Guard for transitions which would tear down an already requested/active TUN.
 * Android's always-on lockdown is the only protection claimed across a missing
 * TUN. This app setting does NOT enable Android lockdown or claim a kill switch
 * when Android has not confirmed it.
 */
internal object TransitionProtection {
    const val PREFS = "vento_connection_settings"
    const val KEY = "protect_active_transitions"
    const val DEFAULT_ENABLED = true
    const val BLOCKED_MESSAGE = "Смена сервера отменена: включите в Android «Постоянный VPN» и «Блокировать соединения без VPN» или отключите защиту смены. Текущая сессия не прервана."

    fun enabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY, DEFAULT_ENABLED)

    fun setEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(KEY, enabled).apply()
    }

    /** Off/failed is not a protected connection. A pending manual start is treated conservatively. */
    fun activeOrPending(state: String?): Boolean = state in setOf("connecting", "connected", "tun_ready", "stopping")

    fun shouldBlock(activeOrPending: Boolean, guardEnabled: Boolean, osLockdownConfirmed: Boolean): Boolean =
        activeOrPending && guardEnabled && !osLockdownConfirmed

    fun blocksTransition(context: Context): Boolean {
        val prefs = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        return shouldBlock(activeOrPending(prefs.getString(VentoVpnService.KEY_STATE, null)), enabled(context),
            VentoVpnService.systemLockdownConfirmed())
    }

    fun blocksProfileSelection(context: Context, identity: String): Boolean {
        val prefs = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        return prefs.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null) != identity && blocksTransition(context)
    }
}
