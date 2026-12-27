package com.vento.vpn.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.background
import androidx.compose.ui.draw.clip
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

internal val HomeSectionTopShape = RoundedCornerShape(topStart = 13.dp, topEnd = 13.dp)
private val HomeSectionBottomShape = RoundedCornerShape(bottomStart = 13.dp, bottomEnd = 13.dp)

internal class HomeScrollSection(
    val id: String,
    val rowKeys: List<String>,
    val header: @Composable (includeRows: Boolean) -> Unit,
    val rowContent: @Composable (index: Int) -> Unit,
    val horizontalPadding: Dp,
    val verticalPadding: Dp
) {
    val keys: HomeScrollSectionKeys get() = HomeScrollSectionKeys(id, rowKeys)
}

@Composable
internal fun HomeScrollLayout(
    modifier: Modifier,
    separate: Boolean,
    top: @Composable () -> Unit,
    subscriptions: List<HomeScrollSection>,
    standalone: HomeScrollSection?
) {
    val sections = subscriptions + listOfNotNull(standalone)
    val subscriptionKeys = subscriptions.map { it.keys }
    val standaloneKeys = standalone?.keys
    val entries = remember(separate, subscriptionKeys, standaloneKeys) {
        homeScrollEntries(separate, subscriptionKeys, standaloneKeys)
    }
    // Keep an independent saved position for each mode when returning from Settings.
    val combinedState = rememberLazyListState()
    val separateState = rememberLazyListState()
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        state = if (separate) separateState else combinedState,
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 2.dp)
    ) {
        items(entries, key = { it.key }, contentType = { it.kind }) { entry ->
            when (entry.kind) {
                HomeScrollKind.TOP -> top()
                HomeScrollKind.GAP -> Spacer(Modifier.height(4.dp))
                HomeScrollKind.SUBSCRIPTIONS_BLOCK -> Column(
                    Modifier.fillMaxWidth().heightIn(max = 420.dp).verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    subscriptions.forEach { section ->
                        key(section.id) { section.header(true) }
                    }
                }
                HomeScrollKind.SECTION_HEADER -> sections[entry.sectionIndex].header(separate)
                HomeScrollKind.SERVER -> {
                    val section = sections[entry.sectionIndex]
                    val first = entry.rowIndex == 0
                    val last = entry.rowIndex == section.rowKeys.lastIndex
                    // Preserve the subscription card's continuous background and existing row content.
                    // No per-row Material Surface, elevation provider or extra layout.
                    // Only the last row needs a rounded clip; all other rows are rects.
                    Box(
                        Modifier.fillMaxWidth()
                            .then(if (last) Modifier.clip(HomeSectionBottomShape) else Modifier)
                            .background(if (section.id.startsWith("subscription:")) ProviderRowBackground else Color(0xFF17243A))
                            .padding(
                                start = section.horizontalPadding,
                                end = section.horizontalPadding,
                                top = if (first) section.verticalPadding else 0.dp,
                                bottom = if (last) section.verticalPadding else 0.dp
                            )
                    ) {
                        section.rowContent(entry.rowIndex)
                    }
                }
            }
        }
    }
}
