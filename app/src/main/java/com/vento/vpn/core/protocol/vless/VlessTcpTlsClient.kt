package com.vento.vpn.core.protocol.vless

import com.vento.vpn.core.profile.VlessProfile
import java.io.EOFException
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

/**
 * Minimal VLESS-over-TCP client supporting both plain TCP (security=none)
 * and authenticated TLS (security=tls). Call from a worker thread.
 */
class VlessTcpTlsClient(
    private val protectSocket: (Socket) -> Boolean,
    private val connectTimeoutMs: Int = 10_000,
    private val readTimeoutMs: Int = 15_000
) {
    fun connect(
        profile: VlessProfile,
        destinationHost: String,
        destinationPort: Int
    ): Socket {
        require(profile.network == "tcp") { "На этом этапе поддерживается только транспорт TCP" }
        require(profile.flow.isNullOrBlank()) { "VLESS flow=${profile.flow} пока не реализован; для этого профиля нужен совместимый XTLS Vision core" }
        require(profile.security == "none" || profile.security == "tls") {
            if (profile.security == "reality") {
                "VLESS Reality пока не реализован: требуется отдельный Reality/TLS handshake"
            } else {
                "Неподдерживаемый тип защиты VLESS: ${profile.security}"
            }
        }
        if (profile.security == "tls") {
            require(!profile.allowInsecure) { "Небезопасный режим TLS запрещён" }
        }

        val rawSocket = Socket()
        var activeSocket: Socket = rawSocket
        try {
            check(protectSocket(rawSocket)) {
                "Не удалось исключить транспортный сокет из VPN-маршрутизации"
            }
            rawSocket.tcpNoDelay = true
            rawSocket.connect(InetSocketAddress(profile.server, profile.port), connectTimeoutMs)
            rawSocket.soTimeout = readTimeoutMs

            if (profile.security == "tls") {
                val tlsPeerHost = profile.serverName?.takeIf { it.isNotBlank() } ?: profile.server
                val tlsSocket = SSLContext.getDefault().socketFactory.createSocket(
                    rawSocket,
                    tlsPeerHost,
                    profile.port,
                    true
                ) as SSLSocket
                activeSocket = tlsSocket
                val parameters = tlsSocket.sslParameters
                parameters.endpointIdentificationAlgorithm = "HTTPS"
                if (profile.alpn.isNotEmpty() &&
                    android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q
                ) {
                    parameters.applicationProtocols = profile.alpn.toTypedArray()
                }
                tlsSocket.sslParameters = parameters
                tlsSocket.soTimeout = readTimeoutMs
                tlsSocket.startHandshake()
            }

            val request = VlessRequestEncoder.encode(profile, destinationHost, destinationPort)
            activeSocket.outputStream.write(request)
            activeSocket.outputStream.flush()
            readResponseHeader(activeSocket)

            // Timeout protects connect/handshake/header only. The flow owner
            // closes the socket on lifecycle events or transport failures.
            activeSocket.soTimeout = 0
            return activeSocket
        } catch (error: Exception) {
            try {
                activeSocket.close()
            } catch (_: Exception) {
                try { rawSocket.close() } catch (_: Exception) {}
            }
            throw error
        }
    }

    private fun readResponseHeader(socket: Socket) {
        val input = socket.inputStream
        val version = input.read()
        if (version < 0) throw EOFException("Сервер закрыл соединение до ответа VLESS")
        if (version != 0) throw IllegalStateException("Неподдерживаемая версия ответа VLESS: $version")
        val addonLength = input.read()
        if (addonLength < 0) throw EOFException("Неполный заголовок ответа VLESS")
        repeat(addonLength) {
            if (input.read() < 0) throw EOFException("Оборвано поле addons в ответе VLESS")
        }
    }
}
