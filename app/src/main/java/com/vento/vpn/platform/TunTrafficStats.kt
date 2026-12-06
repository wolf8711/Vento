package com.vento.vpn.platform

import android.net.TrafficStats
import android.os.Process
import java.io.File

/**
 * Reads VPN traffic counters.
 *
 * On Android VpnService, libbox owns a duplicated VPN file descriptor and its
 * userspace TUN stack is not necessarily registered as a Linux netdev. In that
 * case /proc/net/dev and /sys/class/net cannot see "tun0". We first try kernel
 * interface counters, then fall back to Android per-UID byte counters. The
 * fallback measures this app's network traffic (including encrypted tunnel
 * transport), not inner IP bytes, and is labelled accordingly in the UI.
 */
object TunTrafficStats {
    data class Counters(
        val interfaceName: String,
        val receivedBytes: Long,
        val transmittedBytes: Long,
        val sourceDescription: String
    )

    fun read(): Counters? {
        readProcNetDev()?.let { return it }
        readSysfs()?.let { return it }
        return readAndroidUid()
    }

    private fun readProcNetDev(): Counters? = runCatching {
        val totals = linkedMapOf<String, LongArray>()
        File("/proc/net/dev").useLines { lines ->
            lines.drop(2).forEach { line ->
                val separator = line.indexOf(':')
                if (separator <= 0) return@forEach
                val name = line.substring(0, separator).trim()
                if (!isTunInterface(name)) return@forEach
                val fields = line.substring(separator + 1).trim().split(Regex("\\s+"))
                if (fields.size < 16) return@forEach
                val rx = fields[0].toLongOrNull() ?: return@forEach
                val tx = fields[8].toLongOrNull() ?: return@forEach
                totals[name] = longArrayOf(rx, tx)
            }
        }
        totals.takeIf { it.isNotEmpty() }?.let { values ->
            Counters(
                interfaceName = values.keys.sorted().joinToString(","),
                receivedBytes = values.values.sumOf { it[0] },
                transmittedBytes = values.values.sumOf { it[1] },
                sourceDescription = "Системные счётчики интерфейса"
            )
        }
    }.getOrNull()

    private fun readSysfs(): Counters? = runCatching {
        val interfaces = File("/sys/class/net").listFiles()
            ?.filter { isTunInterface(it.name) }
            .orEmpty()
        val counters = interfaces.mapNotNull { iface ->
            val rx = File(iface, "statistics/rx_bytes").readText().trim().toLongOrNull()
                ?: return@mapNotNull null
            val tx = File(iface, "statistics/tx_bytes").readText().trim().toLongOrNull()
                ?: return@mapNotNull null
            iface.name to longArrayOf(rx, tx)
        }
        if (counters.isEmpty()) null else Counters(
            interfaceName = counters.map { it.first }.sorted().joinToString(","),
            receivedBytes = counters.sumOf { it.second[0] },
            transmittedBytes = counters.sumOf { it.second[1] },
            sourceDescription = "Системные счётчики интерфейса"
        )
    }.getOrNull()

    private fun readAndroidUid(): Counters? = runCatching {
        val uid = Process.myUid()
        val rx = TrafficStats.getUidRxBytes(uid)
        val tx = TrafficStats.getUidTxBytes(uid)
        if (rx < 0L || tx < 0L) return null
        Counters(
            interfaceName = "Android UID $uid",
            receivedBytes = rx,
            transmittedBytes = tx,
            sourceDescription = "Счётчики Android для приложения; включают транспорт VPN"
        )
    }.getOrNull()

    private fun isTunInterface(name: String): Boolean =
        name.startsWith("tun") || name.startsWith("vento")

    fun formatRate(bytesPerSecond: Long): String {
        val value = bytesPerSecond.coerceAtLeast(0)
        return when {
            value >= 1024L * 1024L -> String.format(java.util.Locale.US, "%.1f MB/s", value / (1024.0 * 1024.0))
            value >= 1024L -> String.format(java.util.Locale.US, "%.1f KB/s", value / 1024.0)
            else -> "$value B/s"
        }
    }
}
