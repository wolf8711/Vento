package com.vento.vpn.platform

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.os.Build
import android.os.SystemClock
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.vento.vpn.MainActivity
import java.util.UUID

internal object QuickTileCommands {
    const val EXTRA_TICKET = "com.vento.vpn.extra.QS_TICKET"
    val gate = QuickTileTicketGate(SystemClock::elapsedRealtime) { UUID.randomUUID().toString() }
    val lifecycle = QuickTileLifecycleObservers()

    fun current(context: Context): QuickTileState {
        val values = context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE).all
        val state = quickTileState(
            values[VentoVpnService.KEY_STATE] as? String,
            VentoVpnService.serviceLive,
            values[VentoVpnService.KEY_DESIRED] as? Boolean ?: false,
            values[VentoVpnService.KEY_ACTIVE_PROBE_SESSION_ID] != null
        )
        // A tile must not choose a fallback server when there is no explicit selection.
        val selected = context.getSharedPreferences("vento_profiles", Context.MODE_PRIVATE)
            .getString("selected", null)
        return if (state.action == QuickTileAction.START && selected.isNullOrBlank())
            state.copy(action = QuickTileAction.OPEN) else state
    }
}

class VentoQuickSettingsTile : TileService() {
    private val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, _ -> updateState() }
    private val lifecycleListener: () -> Unit = { updateState() }
    private var listening = false

    override fun onStartListening() {
        super.onStartListening()
        if (!listening) {
            listening = true
            getSharedPreferences(VentoVpnService.STATUS_PREFS, MODE_PRIVATE)
                .registerOnSharedPreferenceChangeListener(listener)
            QuickTileCommands.lifecycle.add(lifecycleListener)
        }
        updateState()
    }

    override fun onStopListening() {
        stopObserving()
        super.onStopListening()
    }

    override fun onDestroy() {
        stopObserving()
        super.onDestroy()
    }

    private fun stopObserving() {
        if (listening) {
            listening = false
            getSharedPreferences(VentoVpnService.STATUS_PREFS, MODE_PRIVATE)
                .unregisterOnSharedPreferenceChangeListener(listener)
            QuickTileCommands.lifecycle.remove(lifecycleListener)
        }
    }

    private fun updateState() {
        val tile = qsTile ?: return
        val current = QuickTileCommands.current(this)
        tile.state = if (current.active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) "Vento" else "Vento · ${current.label}"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) tile.subtitle = current.label
        tile.contentDescription = "Vento · ${current.label}"
        tile.updateTile()
    }

    override fun onClick() {
        super.onClick()
        // The system unlock flow is mandatory before a network-state change.
        if (isLocked) unlockAndRun { openFromTile() } else openFromTile()
    }

    @Suppress("DEPRECATION")
    private fun openFromTile() {
        val intent = Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            .putExtra(QuickTileCommands.EXTRA_TICKET, QuickTileCommands.gate.issue(QuickTileCommands.current(this).action))
        // Reuse the app's foreground permission and cancellation flow rather
        // than issue a second START/STOP command from a background service.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 7102, intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_CANCEL_CURRENT))
        } else startActivityAndCollapse(intent)
    }
}
