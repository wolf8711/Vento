package com.vento.vpn.platform

enum class QuickTileAction { START, STOP, OPEN }

internal data class QuickTileState(val label: String, val active: Boolean, val action: QuickTileAction)

// Do not confuse an external VPN, a persisted orphan, a temporary probe or
// an in-flight transition with a manually connected Vento tunnel.
internal fun quickTileState(state: String?, live: Boolean, desired: Boolean, probe: Boolean): QuickTileState {
    if (probe) return QuickTileState("Проверка", false, QuickTileAction.OPEN)
    if (!live) return QuickTileState("Отключено", false, if (desired) QuickTileAction.OPEN else QuickTileAction.START)
    return when (state) {
        VentoVpnService.STATUS_CONNECTED -> QuickTileState("HTTPS проверен", true, if (desired) QuickTileAction.STOP else QuickTileAction.OPEN)
        VentoVpnService.STATUS_TUN_READY -> QuickTileState("Туннель, без проверки", true, if (desired) QuickTileAction.STOP else QuickTileAction.OPEN)
        VentoVpnService.STATUS_CONNECTING -> QuickTileState("Подключение", false, QuickTileAction.OPEN)
        VentoVpnService.STATUS_STOPPING -> QuickTileState("Отключение", false, QuickTileAction.OPEN)
        else -> QuickTileState("Открыть Vento", false, QuickTileAction.OPEN)
    }
}

// MainActivity is exported for the launcher. An arbitrary Intent extra must
// never be allowed to start/stop a VPN. Only a short-lived, in-process,
// one-use ticket minted by the system-bound tile can issue a command.
internal class QuickTileTicketGate(private val now: () -> Long, private val token: () -> String) {
    private data class Ticket(val token: String, val action: QuickTileAction, val at: Long)
    private var ticket: Ticket? = null

    @Synchronized fun issue(action: QuickTileAction): String {
        val next = Ticket(token(), action, now())
        ticket = next
        return next.token
    }

    @Synchronized fun consume(value: String?): QuickTileAction? {
        val current = ticket ?: return null
        if (now() - current.at !in 0L..30_000L) {
            ticket = null
            return null
        }
        if (value != current.token) return null
        ticket = null
        return current.action
    }
}

// The service can publish DISCONNECTED before Android delivers onDestroy.
// In that interval a listening tile must remain conservative. The later
// in-process lifecycle event refreshes it even if no preference changes.
internal class QuickTileLifecycleObservers {
    private val callbacks = java.util.concurrent.CopyOnWriteArraySet<() -> Unit>()
    fun add(callback: () -> Unit) { callbacks.add(callback) }
    fun remove(callback: () -> Unit) { callbacks.remove(callback) }
    fun changed() {
        // Tile UI is auxiliary; a failed SystemUI callback must not stop VPN.
        callbacks.forEach { callback -> runCatching { callback() } }
    }
}
