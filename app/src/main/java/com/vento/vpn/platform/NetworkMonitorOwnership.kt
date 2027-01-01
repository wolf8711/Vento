package com.vento.vpn.platform

/**
 * One physical monitor lease and one debounced reset per native platform.
 * Calls are serialized by AndroidDefaultNetworkMonitor's monitor lock.
 * A claimed action is always the exact original action, even after retirement.
 */
internal class NetworkMonitorOwnership {
    private var owner: Any? = null
    private var action: (() -> Unit)? = null
    private var pending: Any? = null

    fun begin(owner: Any, action: (() -> Unit)?) {
        clear()
        this.owner = owner
        this.action = action
    }

    fun owns(owner: Any): Boolean = this.owner === owner

    fun clear() {
        owner = null
        action = null
        pending = null
    }

    fun schedule(): Any? {
        if (owner == null || action == null) return null
        return Any().also { pending = it }
    }

    fun take(ticket: Any): (() -> Unit)? {
        if (pending !== ticket || owner == null) return null
        pending = null
        return action
    }
}
