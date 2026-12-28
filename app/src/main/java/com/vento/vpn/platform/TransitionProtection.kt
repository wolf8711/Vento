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
    fun activeOrPending(state: String?, desired: Boolean = false): Boolean = desired || state in setOf("connecting", "connected", "tun_ready", "stopping")

    const val HANDOVER_KEY = "protected_route_handover"
    const val MANUAL = "manual"
    const val AUTO = "auto"
    private val lock = Any()
    private var inProcessOwner: String? = null

    private fun status(context: Context) = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
    fun handoverInProgress(context: Context): Boolean = status(context).contains(HANDOVER_KEY)
    fun handoverOwnedBy(context: Context, owner: String): Boolean = status(context).getString(HANDOVER_KEY, null) == owner
    fun beginHandover(context: Context, owner: String) = synchronized(lock) {
        inProcessOwner = owner
        status(context).edit().putString(HANDOVER_KEY, owner).apply()
    }
    fun beginAutoHandover(context: Context): Boolean = synchronized(lock) {
        if (handoverInProgress(context)) false else { beginHandover(context, AUTO); true }
    }
    fun shouldEnsureHandover(protectedTransition: Boolean, ownerPresent: Boolean): Boolean = protectedTransition && !ownerPresent
    fun ensureManualHandover(context: Context, protectedTransition: Boolean) = synchronized(lock) {
        if (shouldEnsureHandover(protectedTransition, handoverInProgress(context))) beginHandover(context, MANUAL)
    }
    fun endHandover(context: Context, owner: String? = null) = synchronized(lock) {
        val prefs = status(context)
        if (owner == null || prefs.getString(HANDOVER_KEY, null) == owner) {
            inProcessOwner = null
            prefs.edit().remove(HANDOVER_KEY).apply()
        }
    }

    fun reconcileOrphanedHandover(context: Context) = synchronized(lock) {
        if (inProcessOwner == null) status(context).edit().remove(HANDOVER_KEY).apply()
    }

    fun shouldBlock(activeOrPending: Boolean, guardEnabled: Boolean, osLockdownConfirmed: Boolean): Boolean =
        activeOrPending && guardEnabled && !osLockdownConfirmed

    fun blocksTransition(context: Context): Boolean {
        val prefs = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        return shouldBlock(activeOrPending(prefs.getString(VentoVpnService.KEY_STATE, null), prefs.getBoolean(VentoVpnService.KEY_DESIRED, false)), enabled(context),
            VentoVpnService.systemLockdownConfirmed())
    }

    fun blocksProfileSelection(context: Context, identity: String,
                               sourceKey: String = com.vento.vpn.core.profile.XrayRuntimePolicyStore(context).selectedSourceKey().orEmpty()): Boolean {
        val prefs = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        return (prefs.getString(VentoVpnService.KEY_ACTIVE_PROFILE_ID, null) != identity ||
            prefs.getString(VentoVpnService.KEY_ACTIVE_SOURCE_KEY, "").orEmpty() != sourceKey) && blocksTransition(context)
    }
}
