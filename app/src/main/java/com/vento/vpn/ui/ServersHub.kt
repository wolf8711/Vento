package com.vento.vpn.ui

import android.content.Context
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.vento.vpn.core.profile.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private val Subtle = Color(0xFFA8B9CE)
private val Live = Color(0xFF76E1BD)

internal fun HomePreparedCatalog.browserEntries(): List<ServerBrowserEntry> =
    sources.values.flatMap { browserRows(it.providerRows, it.key, it.url, it.title) } +
        standalone.filterNot { isSectionHeaderTitle(it.name) }.map {
            ServerBrowserEntry(it, LOCAL_SERVER_SOURCE, null, "Отдельные серверы", cellular = it.hasMobileLabel())
        }

@Composable
internal fun ServersHub(
    modifier: Modifier,
    library: LibrarySession,
    onBack: () -> Unit,
    onManage: () -> Unit,
    onAutoGroupSelected: (String, PresentedSubscriptionGroup) -> Unit
) {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("vento_home_layout", Context.MODE_PRIVATE) }
    val subscriptions = remember { context.getSharedPreferences("vento_subscriptions", Context.MODE_PRIVATE) }
    val catalog = library.catalog
    val entries by produceState<List<ServerBrowserEntry>>(emptyList(), catalog) {
        value = withContext(Dispatchers.Default) { catalog?.browserEntries().orEmpty() }
    }
    var favorites by remember { mutableStateOf(prefs.getStringSet("starred_rows", emptySet()).orEmpty().toSet()) }
    var starredOnly by rememberSaveable { mutableStateOf(false) }
    var network by rememberSaveable { mutableIntStateOf(0) }
    var source by rememberSaveable { mutableStateOf<String?>(null) }
    var query by rememberSaveable { mutableStateOf("") }
    var protocol by rememberSaveable { mutableStateOf("") }
    var sort by rememberSaveable { mutableIntStateOf(prefs.getInt("all_servers_sort", 0).coerceIn(0, 3)) }
    val sources = remember(catalog) {
        catalog?.sources.orEmpty().values.associate { it.key to it.title } +
            if (catalog?.standalone?.isNotEmpty() == true) mapOf(LOCAL_SERVER_SOURCE to "Отдельные") else emptyMap()
    }
    val filter = source?.takeIf { it in sources }
    val sourceUrl = catalog?.sources?.values?.firstOrNull { it.key == filter }?.url
    val remote = remember(catalog, filter) {
        catalog?.sources.orEmpty().values.filter { (filter == null || it.key == filter) && it.url.startsWith("https://", true) }.map { it.url }
    }
    fun protocolLabel(row: ServerBrowserEntry): String = when {
        row.automatic -> "AUTO"
        row.manualSelector -> "Выбор сервера"
        row.unavailable -> "Недоступные"
        else -> row.profile?.protocolDisplayName() ?: "Недоступные"
    }
    val protocols = remember(entries, filter) {
        entries.asSequence().filter { filter == null || it.sourceId == filter }
            .map { protocolLabel(it) }.distinct().sorted().toList()
    }
    val kind = protocol.takeIf { it in protocols }.orEmpty()
    val pings = library.pings
    val sortingPings = if (sort == 2 && library.checking.isEmpty()) pings else emptyMap()
    val scoped = remember(entries, filter, network, starredOnly, favorites, kind) {
        entries.filter { row ->
            (filter == null || filter == row.sourceId) &&
                (network == 0 || (network == 2) == row.cellular) &&
                (!starredOnly || row.favoriteId in favorites) &&
                (kind.isEmpty() || kind == protocolLabel(row))
        }
    }
    val shown = remember(scoped, query, sort, sortingPings) {
        filterServerBrowserEntries(scoped, null, query, sort, sortingPings)
    }
    val activeId = library.active
    val chosenId = activeId ?: library.selected
    val selected = remember(entries, chosenId, library.pending, activeId, library.publishedRow, library.hasManualBinding) {
        if (library.hasManualBinding) {
            val row = library.publishedRow ?: return@remember null
            return@remember entries.singleOrNull { it.sourceUrl == row.first &&
                it.logicalGroup?.let { group -> "group:${group.group.tag}" } == row.second }?.key
        }
        val title = when (chosenId) {
            subscriptions.getString("home_auto_title_id", null) -> subscriptions.getString("home_auto_title", null)
            subscriptions.getString("selected_row_id", null) -> subscriptions.getString("selected_row_title", null)
            else -> null
        }
        browserSelection(entries, chosenId, subscriptions.getString("home_last_selected_subscription", null), title)
    }
    val state = rememberLazyListState()
    LaunchedEffect(query, filter, network, kind, starredOnly, sort) {
        if (state.firstVisibleItemIndex > 0) state.scrollToItem(0)
    }
    Column(modifier.fillMaxSize().imePadding().padding(horizontal = 12.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.Default.ArrowBack, "Назад") }
            Text("Все серверы", modifier = Modifier.weight(1f), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            IconToggleButton(checked = starredOnly, onCheckedChange = { starredOnly = it }) {
                Icon(if (starredOnly) Icons.Default.Star else Icons.Default.StarBorder, "Только избранные",
                    tint = if (starredOnly) Color(0xFFFFCE68) else Subtle)
            }
            IconButton(onClick = onManage) { Icon(Icons.Default.FolderOpen, "Управление подписками") }
        }
        LazyColumn(Modifier.weight(1f).fillMaxWidth(), state = state,
            contentPadding = PaddingValues(bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(0.dp)) {
            item("controls") {
                OutlinedTextField(value = query, onValueChange = { query = it.take(160) },
                    modifier = Modifier.fillMaxWidth(), singleLine = true,
                    placeholder = { Text("Сервер, страна или протокол") },
                    leadingIcon = { Icon(Icons.Default.Search, null) },
                    trailingIcon = { if (query.isNotEmpty()) IconButton(onClick = { query = "" }) {
                        Icon(Icons.Default.Close, "Очистить поиск")
                    } }, shape = RoundedCornerShape(16.dp))
                Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(filter == null, { source = null; protocol = "" }, { Text("Все · ${entries.size}") })
                    sources.forEach { (id, name) ->
                        FilterChip(filter == id, { source = id; protocol = "" }, { Text(name) })
                    }
                }
                Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("Вся сеть", "Обычные", "LTE").forEachIndexed { index, label ->
                        FilterChip(network == index, { network = index }, { Text(label) })
                    }
                    var expanded by remember { mutableStateOf(false) }
                    Box {
                        FilterChip(kind.isNotEmpty(), { expanded = true }, { Text(kind.ifBlank { "Протокол" }) },
                            trailingIcon = { Icon(Icons.Default.ArrowDropDown, null) })
                        DropdownMenu(expanded, { expanded = false }) {
                            (listOf("") + protocols).forEach { label ->
                                DropdownMenuItem(text = { Text(label.ifBlank { "Все протоколы" }) },
                                    onClick = { protocol = label; expanded = false })
                            }
                        }
                    }
                }
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text("${shown.size} из ${entries.size}", Modifier.weight(1f), color = Subtle, style = MaterialTheme.typography.labelMedium)
                    ServerSortMenu(sort, compact = true) { sort = it; prefs.edit().putInt("all_servers_sort", it).apply() }
                    IconButton(onClick = {
                        if (library.manual) library.cancelPing()
                        else library.ping(shown.flatMapTo(linkedSetOf()) { it.probeIds }, sourceUrl)
                    }, enabled = library.manual || shown.any { it.probeIds.isNotEmpty() }) {
                        Icon(if (library.manual) Icons.Default.Stop else Icons.Default.Speed,
                            if (library.manual) "Остановить пинг" else "Проверить найденные серверы")
                    }
                    if (remote.isNotEmpty()) IconButton(
                        enabled = !library.bulkRunning && library.refreshing.isEmpty(),
                        onClick = { if (remote.size == 1) library.refresh(remote.single()) else library.refreshAll(remote) }
                    ) { Icon(Icons.Default.Refresh, if (remote.size == 1) "Обновить подписку" else "Обновить все подписки") }
                }
                LibraryProgress(library)
            }
            if (catalog == null) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
            else if (shown.isEmpty()) item {
                Column(Modifier.fillMaxWidth().padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(if (entries.isEmpty()) "Нет серверов" else "Нет совпадений", fontWeight = FontWeight.SemiBold)
                    if (entries.isEmpty()) TextButton(onClick = onManage) { Text("Добавить подписку") }
                    else TextButton(onClick = { query = ""; source = null; network = 0; protocol = ""; starredOnly = false }) {
                        Text("Сбросить фильтры")
                    }
                }
            }
            items(shown, key = { it.key }, contentType = { "server" }) { entry ->
                val isSelected = selected == entry.key
                val id = entry.profile?.identity
                val favorite = entry.favoriteId in favorites
                var manualPicker by remember(entry.key) { mutableStateOf(false) }
                val caption = if (entry.logicalGroup == null) entry.profile?.description else entry.logicalGroup.group.description
                ProviderServerRow(
                    title = entry.title, profile = entry.profile, group = entry.logicalGroup?.group,
                    description = caption, selected = isSelected, enabled = library.pending == null && !entry.unavailable,
                    status = if (entry.unavailable) "Не поддерживается" else if (isSelected) {
                        if (activeId != null) if (library.verified) "Подключено" else "Туннель активен" else "Выбран"
                    } else if (entry.manualSelector && entry.profile == null) "Выберите сервер" else null,
                    sourceLabel = if (filter == null) entry.sourceTitle else null,
                    onClick = {
                        if (entry.unavailable) Unit
                        else if (entry.automatic) entry.sourceUrl?.let { entry.logicalGroup?.let { group -> onAutoGroupSelected(it, group) } }
                        else if (entry.manualSelector) {
                            if (entry.profile == null) manualPicker = true
                            else entry.sourceUrl?.let { library.selectManual(it, requireNotNull(entry.logicalGroup).group.tag, entry.profile) }
                        } else entry.profile?.let { library.select(entry.sourceUrl, it) }
                    }
                ) {
                    if (entry.unavailable) Unit
                    else if (entry.automatic) HomePingAction(bestGroupMemberPing(entry.probeIds.map { pings[it] }),
                        entry.probeIds.any { it in library.checking }, !library.manual, groupMemberMeasurement = true) {
                        library.ping(entry.probeIds, entry.sourceUrl)
                    }
                    else if (entry.manualSelector) {
                        ManualSelectorPickerButton(library.pending == null) { manualPicker = true }
                        if (id != null) HomePingAction(pings[id], id in library.checking, !library.manual) {
                            library.ping(setOf(id), entry.sourceUrl)
                        }
                    } else if (id != null) HomePingAction(pings[id], id in library.checking, !library.manual) {
                        library.ping(setOf(id), entry.sourceUrl)
                    }
                    IconToggleButton(checked = favorite, onCheckedChange = { add ->
                        favorites = if (add) favorites + entry.favoriteId else favorites - entry.favoriteId
                        prefs.edit().putStringSet("starred_rows", favorites).apply()
                    }, modifier = Modifier.size(32.dp)) {
                        Icon(if (favorite) Icons.Default.Star else Icons.Default.StarBorder,
                            if (favorite) "Удалить из избранного" else "В избранное",
                            tint = if (favorite) Color(0xFFFFCE68) else Subtle, modifier = Modifier.size(17.dp))
                    }
                }
                if (manualPicker && entry.logicalGroup != null) ManualSelectorDialog(entry.logicalGroup, { manualPicker = false }) { member ->
                    manualPicker = false
                    entry.sourceUrl?.let { library.selectManual(it, entry.logicalGroup.group.tag, member.withDisplayName(entry.title)) }
                }
            }
        }
    }
}

@Composable
internal fun LibraryProgress(library: LibrarySession) {
    if (library.bulkRunning || library.refreshing.isNotEmpty() || library.manual) {
        LinearProgressIndicator(Modifier.fillMaxWidth())
    }
    val label = when {
        library.manual -> library.message
        library.bulkRunning -> library.bulkProgress
        library.refreshing.isNotEmpty() -> "Обновление подписки…"
        library.message.isNotBlank() -> library.message
        else -> library.bulkProgress
    }
    if (label.isNotBlank()) Text(label, color = Subtle, style = MaterialTheme.typography.bodySmall)
}
