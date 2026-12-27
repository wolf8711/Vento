package com.vento.vpn.ui

import android.content.SharedPreferences
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material.icons.filled.Check
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

internal val homeLooks = listOf("Классика", "Океан", "Изумруд", "Северное сияние")
internal val listLooks = homeLooks + listOf("Минимализм", "Волна", "Цветные протоколы", "Цветные подписки")

internal data class HomeLook(val background: Int, val button: Int, val servers: Int) {
    val preset: Int get() = if (servers == background && button == 6 + background) background else -1
    fun save(prefs: SharedPreferences) {
        prefs.edit().putInt("home_background", background).putInt("power_theme", button)
            .putInt("home_servers", servers).apply()
    }
    companion object {
        fun read(prefs: SharedPreferences) = HomeLook(
            prefs.getInt("home_background", 0).takeIf { it in homeLooks.indices } ?: 0,
            prefs.getInt("power_theme", 6).takeIf { it in 1..9 } ?: 6,
            prefs.getInt("home_servers", 0).takeIf { it in listLooks.indices } ?: 0
        )
    }
}

@Composable
internal fun LookPicker(label: String, names: List<String>, current: Int, onPick: (Int) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        Row(Modifier.fillMaxWidth().clickable { open = true }.padding(vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(label, fontWeight = FontWeight.SemiBold)
                Text(names.getOrNull(current) ?: "Свой вариант", color = Color(0xFFBBC6DB),
                    style = MaterialTheme.typography.bodySmall)
            }
            Icon(Icons.Default.ArrowDropDown, null)
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }, containerColor = Color(0xFF151D30)) {
            names.forEachIndexed { index, name ->
                DropdownMenuItem(text = { Text(name, color = Color.White) },
                    trailingIcon = { if (index == current) Icon(Icons.Default.Check, null, tint = lookTint(index)) },
                    onClick = { open = false; onPick(index) })
            }
        }
    }
}

internal fun lookTint(index: Int, key: String = "") = when (index) {
    1 -> Color(0xFF53DCFF)
    2 -> Color(0xFF83F4C5)
    3 -> Color(0xFFC0A3FF)
    5 -> Color(0xFF4EE3DE)
    7 -> when (key.hashCode().and(3)) {
        0 -> Color(0xFF6FB7FF)
        1 -> Color(0xFFFFBD75)
        2 -> Color(0xFF88DEBE)
        else -> Color(0xFFDF9DF7)
    }
    else -> Color(0xFF86F2C2)
}

internal fun lookBase(index: Int) = when (index) {
    1 -> Color(0xFF06192C)
    2 -> Color(0xFF0D191B)
    3 -> Color(0xFF15132D)
    5 -> Color(0xFF092330)
    else -> Color(0xFF111827)
}

// Cache the paths and gradients until the surface changes size or palette.
internal fun Modifier.lookWaves(index: Int, banner: Boolean = false): Modifier {
    if (index !in 1..3 && index != 5) return this
    return drawWithCache {
        val w = size.width
        val h = size.height
        val tint = lookTint(index)
        val glow = Brush.radialGradient(listOf(tint.copy(alpha = 0.18f), Color.Transparent),
            center = Offset(w * 0.72f, h * 0.22f), radius = w.coerceAtLeast(1f) * 0.7f)
        val ink = Brush.horizontalGradient(listOf(tint.copy(alpha = 0.03f),
            tint.copy(alpha = if (banner) 0.22f else 0.09f),
            (if (index == 3) Color(0xFF7182FF) else tint).copy(alpha = 0.45f),
            (if (index == 3) Color(0xFFFFAF99) else tint).copy(alpha = 0.06f)))
        val paths = List(if (banner) 2 else 4) { i ->
            val y = h * (if (banner) 0.48f else if (i < 2) 0.2f else 0.75f)
            val a = h * (if (banner) 0.58f else 0.14f) * (if (i % 2 == 0) 1f else -0.65f)
            Path().apply {
                moveTo(0f, y + a * 0.25f)
                cubicTo(w * 0.34f, y - a, w * 0.6f, y + a, w, y - a * 0.36f)
            }
        }
        onDrawBehind {
            drawRect(glow)
            paths.forEach { path ->
                drawPath(path, ink, alpha = 0.16f, style = Stroke(15.dp.toPx()))
                drawPath(path, ink, alpha = 0.32f, style = Stroke(5.dp.toPx()))
                drawPath(path, ink, style = Stroke(1.dp.toPx()))
            }
        }
    }
}

internal fun protocolInk(line: String): Color = when {
    line.contains("reality", true) -> Color(0xFF81EBC6)
    line.contains("hysteria", true) -> Color(0xFFFFD584)
    line.contains("vless", true) -> Color(0xFF80D6FF)
    line.contains("trojan", true) -> Color(0xFFFFACBD)
    else -> Color(0xFFCEC4FF)
}
