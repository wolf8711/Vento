package com.vento.vpn.core.protocol.vless

import com.vento.vpn.core.profile.VlessProfile
import java.io.EOFException
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket

/**
 * Minimal VLESS-over-TCP-over-TLS client.
 *
 * Call from a worker thread. The returned socket is authenticated with the
 * platform trust store and hostname verification. The caller owns its lifetime.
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
    ): SSLSocket {
        require(profile.network == "tcp") { "На этом этапе поддерживается только транспорт TCP" }
        require(profile.security == "tls") { "На этом этапе требуется security=tls" }
        require(profile.flow.isNullOrBlank()) { "VLESS flow пока не реализован" }
        require(!profile.allowInsecure) { "Небезопасный режим TLS запрещён" }

        val rawSocket = Socket()
        var tlsSocket: SSLSocket? = null
        try {
            check(protectSocket(rawSocket)) {
                "Не удалось исключить транспортный сокет из VPN-маршрутизации"
            }
            rawSocket.tcpNoDelay = true
            rawSocket.connect(InetSocketAddress(profile.server, profile.port), connectTimeoutMs)

            val factory = SSLContext.getDefault().socketFactory
            // The TCP connection goes to profile.server, while TLS SNI and
            // certificate hostname verification must use the configured SNI name
            // when the subscription provides one.
            val tlsPeerHost = profile.serverName?.takeIf { it.isNotBlank() } ?: profile.server
            tlsSocket = factory.createSocket(
                rawSocket,
                tlsPeerHost,
                profile.port,
                true
            ) as SSLSocket
            tlsSocket.soTimeout = readTimeoutMs
            val parameters = tlsSocket.sslParameters
            parameters.endpointIdentificationAlgorithm = "HTTPS"
            if (profile.alpn.isNotEmpty() && android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                parameters.applicationProtocols = profile.alpn.toTypedArray()
            }
            tlsSocket.sslParameters = parameters
            tlsSocket.startHandshake()

            val request = VlessRequestEncoder.encode(profile, destinationHost, destinationPort)
            tlsSocket.outputStream.write(request)
            tlsSocket.outputStream.flush()
            readResponseHeader(tlsSocket)

            // The timeout above protects the handshake/header only. An idle but
            // otherwise healthy TCP stream must remain open; the bridge owns its
            // own idle-flow timeout and closes the socket when appropriate.
            tlsSocket.soTimeout = 0
            return tlsSocket
        } catch (error: Exception) {
            try {
                tlsSocket?.close() ?: rawSocket.close()
            } catch (_: Exception) {
                // Preserve the original connection error.
            }
            throw error
        }
    }

    private fun readResponseHeader(socket: SSLSocket) {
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
