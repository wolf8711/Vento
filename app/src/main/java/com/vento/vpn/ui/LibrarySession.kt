package com.vento.vpn.ui

import androidx.compose.runtime.*
import com.vento.vpn.core.profile.VpnProfile

/** Owned by VentoApp. The retained Home controller handles work across screen changes. */
@Stable
internal class LibrarySession {
    var catalog by mutableStateOf<HomePreparedCatalog?>(null)
    var selected by mutableStateOf<String?>(null)
    var publishedRow by mutableStateOf<Pair<String, String>?>(null)
    var hasManualBinding by mutableStateOf(false)
    var active by mutableStateOf<String?>(null)
    var verified by mutableStateOf(false)
    var pending by mutableStateOf<String?>(null)
    var pings by mutableStateOf<Map<String, String>>(emptyMap())
    var sourcePings by mutableStateOf<Map<String, Map<String, String>>>(emptyMap())
    var sourceChecking by mutableStateOf<Map<String, Set<String>>>(emptyMap())
    var globalPingMethod by mutableStateOf("tcp")
    var manualSource by mutableStateOf<String?>(null)
    var sourcePingSaving by mutableStateOf(false)
    lateinit var saveSourcePing: (SourcePingMethodSnapshot, String) -> Unit
    var checking by mutableStateOf<Set<String>>(emptySet())
    var manual by mutableStateOf(false)
    var message by mutableStateOf("")
    var refreshing by mutableStateOf<Set<String>>(emptySet())
    var bulkProgress by mutableStateOf("")
    var bulkRunning by mutableStateOf(false)
    lateinit var ping: (Set<String>, String?) -> Unit
    lateinit var cancelPing: () -> Unit
    lateinit var refresh: (String) -> Unit
    lateinit var refreshAll: (List<String>) -> Unit
    lateinit var select: (String?, VpnProfile) -> Unit
    lateinit var selectManual: (String, String, VpnProfile) -> Unit
}
