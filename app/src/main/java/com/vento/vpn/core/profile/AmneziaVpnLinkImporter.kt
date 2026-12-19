package com.vento.vpn.core.profile

import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.zip.InflaterInputStream

/**
 * Imports Amnezia `vpn://` subscription records.
 *
 * LxBox accepts both bare Base64 JSON and Amnezia qCompress framing
 * (4-byte big-endian uncompressed length followed by a zlib stream).
 * Only WireGuard/AmneziaWG containers are materialized as Vento profiles.
 */
object AmneziaVpnLinkImporter {
    private const val MAX_LINK_CHARS = 512 * 1024
    private const val MAX_INFLATED_BYTES = 4 * 1024 * 1024

    fun parseAll(link: String): List<Pair<String, VpnProfile>> {
        val value = link.trim()
        require(value.startsWith("vpn://", ignoreCase = true)) {
            "Это не Amnezia vpn:// ссылка"
        }
        require(value.length <= MAX_LINK_CHARS) { "Ссылка Amnezia слишком большая" }

        val payloadAndName = value.substringAfter("://")
        val encoded = payloadAndName.substringBefore('#').filterNot(Char::isWhitespace)
        val requestedName = payloadAndName.substringAfter('#', "")
            .takeIf(String::isNotBlank)
            ?.let { runCatching { java.net.URLDecoder.decode(it, Charsets.UTF_8.name()) }.getOrDefault(it) }

        val bytes = decodeBase64(encoded)
            ?: throw VpnShareLinkParseException("Не удалось декодировать Amnezia vpn://")
        val jsonText = inflateOrPlainJson(bytes)
            ?: throw VpnShareLinkParseException("Amnezia vpn://: данные не являются JSON/qCompress")
        val root = runCatching { JSONObject(jsonText) }.getOrElse {
            throw VpnShareLinkParseException("Некорректный JSON-профиль Amnezia")
        }
        val containers = root.optJSONArray("containers")
            ?: throw VpnShareLinkParseException("В профиле Amnezia отсутствует containers[]")

        val description = root.optString("description").takeIf(String::isNotBlank)
            ?: root.optString("hostName").takeIf(String::isNotBlank)
        val defaultContainer = root.optString("defaultContainer")
            .takeIf(String::isNotBlank)
        val result = LinkedHashMap<String, Pair<String, VpnProfile>>()

        for (index in 0 until containers.length()) {
            val container = containers.optJSONObject(index) ?: continue
            val containerName = container.optString("container").takeIf(String::isNotBlank)
            val ini = extractIni(container.opt("awg")) ?: extractIni(container.opt("wireguard"))
                ?: continue
            val label = when {
                requestedName != null && (containerName == defaultContainer || defaultContainer == null && result.isEmpty()) -> requestedName
                requestedName != null && containerName != null -> "$requestedName $containerName"
                requestedName != null -> requestedName
                description != null && (containerName == defaultContainer || defaultContainer == null && result.isEmpty()) -> description
                description != null && containerName != null -> "$description $containerName"
                else -> containerName
            }
            val normalizedIni = substituteDns(ini, root)
            val peerConfigs = splitPeers(normalizedIni)
            peerConfigs.forEachIndexed { peerIndex, peerConfig ->
                val peerLabel = when {
                    label.isNullOrBlank() -> null
                    peerConfigs.size == 1 -> label
                    else -> "$label · ${peerIndex + 1}"
                }
                val source = if (peerLabel.isNullOrBlank()) peerConfig else "# $peerLabel\n$peerConfig"
                // A broken peer must not discard other peers or containers.
                val profile = runCatching { VpnShareLinkParser.parse(source) }.getOrNull()
                    ?: return@forEachIndexed
                result[profile.identity] = source to profile
            }
        }

        if (result.isEmpty()) {
            throw VpnShareLinkParseException("В профиле Amnezia нет поддерживаемых WireGuard/AmneziaWG контейнеров")
        }
        return result.values.toList()
    }

    /** Split Amnezia wg-quick configs into one validated profile per [Peer]. */
    private fun splitPeers(source: String): List<String> {
        val interfaceLines = mutableListOf<String>()
        val peerBlocks = mutableListOf<MutableList<String>>()
        var currentPeer: MutableList<String>? = null
        var section = ""
        source.lineSequence().forEach { line ->
            val trimmed = line.trim()
            if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
                section = trimmed.substring(1, trimmed.length - 1).trim().lowercase()
                if (section == "peer") {
                    currentPeer = mutableListOf("[Peer]")
                    peerBlocks += currentPeer!!
                } else currentPeer = null
                if (section != "peer") interfaceLines += line
            } else if (section == "peer") {
                currentPeer?.add(line)
            } else {
                interfaceLines += line
            }
        }
        if (peerBlocks.isEmpty()) return listOf(source)
        val base = interfaceLines.joinToString("\n").trim()
        return peerBlocks.map { (base + "\n" + it.joinToString("\n")).trim() }
    }

    private fun extractIni(protocolValue: Any?): String? {
        val protocol = protocolValue as? org.json.JSONObject ?: return null
        val lastConfigValue = protocol.opt("last_config")
        val lastConfig = when (lastConfigValue) {
            is JSONObject -> lastConfigValue
            is String -> runCatching { JSONObject(lastConfigValue) }.getOrNull()
            else -> null
        } ?: return null
        val ini = lastConfig.optString("config").takeIf(String::isNotBlank) ?: return null
        if (!ini.contains("[Interface]", ignoreCase = true) ||
            !ini.contains("[Peer]", ignoreCase = true)) return null

        val mtu = lastConfig.opt("mtu")?.toString()?.toIntOrNull()?.takeIf { it in 576..9000 }
        if (mtu == null || Regex("(?im)^\\s*MTU\\s*=").containsMatchIn(ini)) return ini
        val lines = ini.lines().toMutableList()
        val interfaceIndex = lines.indexOfFirst { it.trim().equals("[Interface]", true) }
        if (interfaceIndex >= 0) lines.add(interfaceIndex + 1, "MTU = $mtu")
        return lines.joinToString("\n")
    }

    private fun substituteDns(ini: String, root: JSONObject): String {
        val replacements = mapOf(
            "$" + "PRIMARY_DNS" to root.optString("dns1"),
            "$" + "SECONDARY_DNS" to root.optString("dns2")
        )
        return ini.lineSequence().mapNotNull { line ->
            if (!line.trimStart().startsWith("DNS", true) || !line.contains('=')) return@mapNotNull line
            val prefix = line.substringBefore('=')
            val values = line.substringAfter('=').split(',').map { raw ->
                val item = raw.trim()
                replacements[item] ?: item
            }.filter(String::isNotBlank)
            if (values.isEmpty()) null else "$prefix = ${values.joinToString(", ")}"
        }.joinToString("\n")
    }

    private fun decodeBase64(value: String): ByteArray? {
        if (value.isBlank()) return null
        val normalized = value.replace('-', '+').replace('_', '/')
        val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
        return runCatching { Base64.getDecoder().decode(padded) }.getOrNull()
            ?: runCatching { Base64.getUrlDecoder().decode(value) }.getOrNull()
    }

    private fun inflateOrPlainJson(bytes: ByteArray): String? {
        if (bytes.size > 4) {
            val claimed = ((bytes[0].toLong() and 0xff) shl 24) or
                ((bytes[1].toLong() and 0xff) shl 16) or
                ((bytes[2].toLong() and 0xff) shl 8) or
                (bytes[3].toLong() and 0xff)
            if (claimed in 1..MAX_INFLATED_BYTES.toLong()) {
                val inflated = runCatching {
                    InflaterInputStream(ByteArrayInputStream(bytes, 4, bytes.size - 4)).use { input ->
                        val output = ByteArrayOutputStream()
                        val buffer = ByteArray(8192)
                        var total = 0
                        while (true) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            total += count
                            require(total <= MAX_INFLATED_BYTES) { "Amnezia payload exceeds decompression limit" }
                            output.write(buffer, 0, count)
                        }
                        output.toByteArray()
                    }
                }.getOrNull()
                if (inflated != null && inflated.size.toLong() == claimed) {
                    return runCatching { inflated.toString(Charsets.UTF_8) }.getOrNull()
                }
            }
        }
        val plain = runCatching { bytes.toString(Charsets.UTF_8) }.getOrNull() ?: return null
        return plain.takeIf { it.trimStart().startsWith("{") }
    }
}
