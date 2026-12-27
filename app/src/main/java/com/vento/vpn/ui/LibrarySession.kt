package com.vento.vpn.ui

import androidx.compose.runtime.*
import com.vento.vpn.core.profile.VpnProfile

/** Owned by VentoApp. The retained Home controller handles work across screen changes. */
@Stable
internal class LibrarySession {
    var catalog by mutableStateOf<HomePreparedCatalog?>(null)
    var selected by mutableStateOf<String?>(null)
    var publishedRow by mutableStateOf<Pair<String, String>?>(null)
    var active by mutableStateOf<String?>(null)
    var verified by mutableStateOf(false)
    var pending by mutableStateOf<String?>(null)
    var pings by mutableStateOf<Map<String, String>>(emptyMap())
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
}
