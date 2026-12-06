package com.vento.vpn.platform

import java.io.File

/**
 * Reads byte counters from Android's VPN TUN network interface.
 * Returns null when no tun* interface is currently exposed by the kernel.
 */
object TunTrafficStats {
    data class Counters(val receivedBytes: Long, val transmittedBytes: Long)

    fun read(): Counters? {
        return try {
            val lines = File("/proc/net/dev").readLines()
            var received = 0L
            var transmitted = 0L
            var found = false
            for (line in lines.drop(2)) {
                val separator = line.indexOf(':')
                if (separator <= 0) continue
                val name = line.substring(0, separator).trim()
                if (!name.startsWith("tun") && !name.startsWith("vento")) continue
                val fields = line.substring(separator + 1).trim().split(Regex("\\s+"))
                if (fields.size < 16) continue
                received += fields[0].toLongOrNull() ?: continue
                transmitted += fields[8].toLongOrNull() ?: continue
                found = true
            }
            if (found) Counters(received, transmitted) else null
        } catch (_: Exception) {
            null
        }
    }

    fun formatRate(bytesPerSecond: Long): String {
        val value = bytesPerSecond.coerceAtLeast(0)
        return when {
            value >= 1024L * 1024L -> String.format(java.util.Locale.US, "%.1f MB/s", value / (1024.0 * 1024.0))
            value >= 1024L -> String.format(java.util.Locale.US, "%.1f KB/s", value / 1024.0)
            else -> "$value B/s"
        }
    }
}
