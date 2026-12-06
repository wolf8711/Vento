package com.vento.vpn

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.compose.setContent
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.core.content.ContextCompat
import com.vento.vpn.core.diagnostics.DiagnosticsStore
import com.vento.vpn.core.profile.VlessProfileStore
import com.vento.vpn.platform.VentoVpnService

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { VentoRoot() }
    }
}

@Composable
internal fun VentoRoot() {
    val context = androidx.compose.ui.platform.LocalContext.current
    val profileStore = remember(context) { VlessProfileStore(context) }
    var selectedTab by rememberSaveable { mutableStateOf(VentoTab.HOME) }
    var vpnState by rememberSaveable {
        mutableStateOf(
            context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
                .getString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
                ?: VentoVpnService.STATUS_DISCONNECTED
        )
    }
    var vpnMessage by rememberSaveable {
        mutableStateOf(
            context.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
                .getString(VentoVpnService.KEY_MESSAGE, "VPN остановлен") ?: "VPN остановлен"
        )
    }

    DisposableEffect(context) {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                if (intent?.action == VentoVpnService.ACTION_STATUS) {
                    vpnState = intent.getStringExtra(VentoVpnService.EXTRA_STATE) ?: VentoVpnService.STATUS_FAILED
                    vpnMessage = intent.getStringExtra(VentoVpnService.EXTRA_MESSAGE) ?: "Статус изменён"
                }
            }
        }
        ContextCompat.registerReceiver(
            context, receiver, IntentFilter(VentoVpnService.ACTION_STATUS),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        onDispose { runCatching { context.unregisterReceiver(receiver) } }
    }

    val vpnPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVentoService(context, VentoVpnService.ACTION_START)
            vpnState = VentoVpnService.STATUS_CONNECTING
            vpnMessage = "Запуск VPN…"
        } else {
            vpnState = VentoVpnService.STATUS_FAILED
            vpnMessage = "Разрешение VPN отклонено"
        }
    }

    val toggleVpn = {
        if (vpnState == VentoVpnService.STATUS_CONNECTED ||
            vpnState == VentoVpnService.STATUS_CONNECTING
        ) {
            startVentoService(context, VentoVpnService.ACTION_STOP)
            vpnMessage = "Остановка запрошена…"
        } else {
            val permission = VpnService.prepare(context)
            if (permission == null) {
                startVentoService(context, VentoVpnService.ACTION_START)
                vpnState = VentoVpnService.STATUS_CONNECTING
                vpnMessage = "Запуск VPN…"
            } else vpnPermission.launch(permission)
        }
    }

    VentoTheme {
        VentoShell(
            selectedTab = selectedTab,
            onTabSelected = { selectedTab = it },
            vpnState = vpnState,
            vpnMessage = vpnMessage,
            onToggleVpn = toggleVpn,
            profileStore = profileStore
        )
    }
}

private fun startVentoService(context: Context, action: String) {
    val intent = Intent(context, VentoVpnService::class.java).setAction(action)
    if (action == VentoVpnService.ACTION_START) ContextCompat.startForegroundService(context, intent)
    else context.startService(intent)
}
