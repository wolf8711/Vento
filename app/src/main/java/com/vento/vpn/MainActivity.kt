package com.vento.vpn

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.vento.vpn.platform.QuickTileAction
import com.vento.vpn.platform.QuickTileCommands
import com.vento.vpn.platform.WidgetCommand
import com.vento.vpn.platform.WidgetCommands
import com.vento.vpn.ui.VentoApp

class MainActivity : ComponentActivity() {
    private var tileAction by mutableStateOf<QuickTileAction?>(null)
    private var widgetCommand by mutableStateOf<WidgetCommand?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        acceptTileIntent(intent)
        WidgetCommands.refresh(this)
        setContent {
            VentoApp(tileAction = tileAction, validateTileAction = { widgetCommand?.isFresh(this) ?: true },
                onTileHandled = { tileAction = null; widgetCommand = null })
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        acceptTileIntent(intent)
    }

    private fun acceptTileIntent(intent: Intent) {
        // A forged/replayed launcher Intent can only open the app.
        if (intent.hasExtra(WidgetCommands.EXTRA_TOKEN)) {
            runCatching { WidgetCommands.consume(this, intent) }.getOrNull()?.let {
                widgetCommand = it
                tileAction = it.action
            }
            return
        }
        QuickTileCommands.gate.consume(intent.getStringExtra(QuickTileCommands.EXTRA_TICKET))?.let {
            widgetCommand = null
            tileAction = it
        }
    }
}
