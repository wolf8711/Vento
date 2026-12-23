package com.vento.vpn.ui

import android.os.SystemClock
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import com.vento.vpn.platform.TunTrafficStats
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

internal data class TrafficSample(val name: String, val rx: Long, val tx: Long, val time: Long)

internal fun rateSince(before: TrafficSample?, after: TrafficSample?): Pair<Long, Long>? {
    if (before == null || after == null || before.name != after.name) return null
    val millis = after.time - before.time
    if (millis !in 250L..6000L || after.rx < before.rx || after.tx < before.tx) return null
    return ((after.rx - before.rx) * 1000.0 / millis).toLong() to
        ((after.tx - before.tx) * 1000.0 / millis).toLong()
}

@Composable
internal fun LiveTraffic(identity: String?) {
    val view = LocalView.current
    val label by produceState<String?>(null, identity, view) {
        value = null
        var previous: TrafficSample? = null
        while (true) {
            val current = if (view.isShown && view.hasWindowFocus()) withContext(Dispatchers.IO) {
                TunTrafficStats.read()?.let {
                    TrafficSample(it.interfaceName, it.receivedBytes, it.transmittedBytes, SystemClock.elapsedRealtime())
                }
            } else null
            val rate = rateSince(previous, current)
            value = if (current == null || rate == null) null else {
                val source = if (current.name.startsWith("Android UID")) "Приложение" else "TUN"
                "$source · ↓ ${TunTrafficStats.formatRate(rate.first)}  ↑ ${TunTrafficStats.formatRate(rate.second)}"
            }
            previous = current
            delay(1500L)
        }
    }
    label?.let { Text(it, color = Color(0xFF74DECF), style = MaterialTheme.typography.labelSmall) }
}
