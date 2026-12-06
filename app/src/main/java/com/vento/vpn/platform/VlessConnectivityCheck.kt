package com.vento.vpn.platform

import android.util.Log
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Separates raw VLESS TCP reachability from proxy-side DNS resolution.
 * All remote sockets are created through sing-box's loopback-only SOCKS5 inbound.
 */
internal object VlessConnectivityCheck {
    private const val TAG = "VentoConnectivity"
    private const val SOCKS_HOST = "127.0.0.1"
    private const val SOCKS_PORT = 20808
    private const val TCP_TEST_IP = "1.1.1.1"
    private const val TARGET_HOST = "www.cloudflare.com"
    private const val TARGET_PORT = 443
    private const val TARGET_PATH = "/cdn-cgi/trace"
    private const val TIMEOUT_MS = 12_000

    data class Result(
        val dnsPassed: Boolean,
        val tcpPassed: Boolean,
        val tlsPassed: Boolean,
        val httpStatus: Int?,
        val responseBytes: Int,
        val failedStage: String? = null,
        val error: String? = null
    )

    /** True only when the local SOCKS socket accepts a valid SOCKS5 greeting. */
    fun isProxyReady(): Boolean = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(SOCKS_HOST, SOCKS_PORT), 700)
            socket.soTimeout = 1000
            val input = BufferedInputStream(socket.getInputStream())
            val output = BufferedOutputStream(socket.getOutputStream())
            output.write(byteArrayOf(0x05, 0x01, 0x00))
            output.flush()
            val greeting = readExact(input, 2)
            greeting[0] == 0x05.toByte() && greeting[1] == 0x00.toByte()
        }
    } catch (_: Exception) { false }

    private fun awaitProxyReady(timeoutMs: Long = 20_000): Boolean {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000
        while (System.nanoTime() < deadline) {
            if (isProxyReady()) return true
            Thread.sleep(250)
        }
        return isProxyReady()
    }

    fun run(): Result {
        var dnsPassed = false
        var tcpPassed = false
        var tlsPassed = false
        var status: Int? = null
        var responseBytes = 0
        var stage = "LOCAL_PROXY_CONNECT"
        var lastError: Exception? = null
        try {
            if (!awaitProxyReady()) {
                return Result(false, false, false, null, 0,
                    "LOCAL_PROXY_NOT_READY", "Прокси SOCKS 127.0.0.1:20808 не готов")
            }

            // Do not fail a valid tunnel because one public test IP is filtered.
            // These are independent HTTPS anycast/public endpoints.
            stage = "VLESS_TCP_NUMERIC_IP"
            val tcpTargets = listOf("1.1.1.1", "8.8.8.8", "9.9.9.9")
            val tcpFailures = mutableListOf<String>()
            for (address in tcpTargets) {
                try {
                    socksConnect(address, TARGET_PORT).use { tcpPassed = true }
                    break
                } catch (error: Exception) {
                    lastError = error
                    tcpFailures += "$address: ${error.message ?: error.javaClass.simpleName}"
                    Log.w(TAG, "VLESS TCP probe failed for $address", error)
                }
            }
            if (!tcpPassed) {
                throw IllegalStateException(
                    "SOCKS5 CONNECT не установил TCP ни к одному контрольному адресу " +
                        "на порту $TARGET_PORT (${tcpFailures.joinToString("; ")})",
                    lastError
                )
            }

            // A single DNS/HTTPS probe is not authoritative: networks and servers
            // may block a particular test domain. Accept the first valid HTTPS
            // response from independent providers instead of waiting for EOF.
            val targets = listOf(
                TARGET_HOST to TARGET_PATH,
                "www.google.com" to "/robots.txt",
                "example.com" to "/"
            )
            var lastStage = "PROXY_DNS_AND_TCP"
            for ((host, path) in targets) {
                try {
                    val socket = socksConnect(host, TARGET_PORT)
                    dnsPassed = true
                    socket.use { plain ->
                        lastStage = "TLS_HANDSHAKE:$host"
                        val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                            .createSocket(plain, host, TARGET_PORT, true) as SSLSocket
                        ssl.soTimeout = TIMEOUT_MS
                        val params = ssl.sslParameters
                        params.endpointIdentificationAlgorithm = "HTTPS"
                        ssl.sslParameters = params
                        ssl.startHandshake()
                        tlsPassed = true

                        lastStage = "HTTPS_HEADERS:$host"
                        val request = "GET $path HTTP/1.1\r\n" +
                            "Host: $host\r\n" +
                            "User-Agent: Vento-Connectivity-Check/1.0\r\n" +
                            "Accept: */*\r\n" +
                            "Connection: close\r\n\r\n"
                        ssl.outputStream.write(request.toByteArray(Charsets.US_ASCII))
                        ssl.outputStream.flush()

                        val header = readHttpHeaders(ssl)
                        val firstLine = header.toString(Charsets.ISO_8859_1).substringBefore("\r\n")
                        val httpStatus = Regex("^HTTP/\\d(?:\\.\\d)?\\s+(\\d{3})")
                            .find(firstLine)?.groupValues?.get(1)?.toIntOrNull()
                        check(httpStatus != null && httpStatus in 200..399) {
                            "HTTPS returned invalid status: $firstLine"
                        }
                        // Headers alone only prove a handshake. Read actual response
                        // payload before declaring the VLESS data path operational.
                        val bodyProbe = ByteArray(4096)
                        val bodyBytes = ssl.inputStream.read(bodyProbe)
                        check(bodyBytes > 0) {
                            "HTTPS returned headers but no response payload (status=$httpStatus)"
                        }
                        responseBytes = bodyBytes
                        status = httpStatus
                        ssl.close()
                    }
                    return Result(dnsPassed, tcpPassed, tlsPassed, status, responseBytes)
                } catch (error: Exception) {
                    lastError = error
                    stage = lastStage
                    Log.w(TAG, "VLESS HTTPS probe failed for $host at $lastStage", error)
                }
            }
            throw lastError ?: IllegalStateException("Не удалось проверить HTTPS через VLESS")
        } catch (error: Exception) {
            Log.w(TAG, "VLESS connectivity probe failed at $stage", error)
            return Result(
                dnsPassed, tcpPassed, tlsPassed, status, responseBytes,
                stage, "${error.javaClass.simpleName}: ${error.message ?: "no details"}"
            )
        }
    }

    /** Read only the bounded HTTP header; waiting for EOF can create false timeouts. */
    private fun readHttpHeaders(socket: SSLSocket): ByteArray {
        val input = socket.inputStream
        val output = java.io.ByteArrayOutputStream()
        var matched = 0
        val terminator = byteArrayOf(13, 10, 13, 10)
        while (output.size() < 16 * 1024) {
            val value = input.read()
            check(value >= 0) { "HTTPS connection closed before response headers" }
            output.write(value)
            matched = when {
                value == (terminator[matched].toInt() and 0xff) -> matched + 1
                value == 13 -> 1
                else -> 0
            }
            if (matched == terminator.size) return output.toByteArray()
        }
        throw IllegalStateException("HTTPS response headers exceed 16 KiB")
    }

    private fun socksConnect(host: String, port: Int): Socket {
        val socket = Socket()
        try {
            socket.connect(InetSocketAddress(SOCKS_HOST, SOCKS_PORT), 5_000)
            socket.soTimeout = TIMEOUT_MS
            val input = BufferedInputStream(socket.getInputStream())
            val output = BufferedOutputStream(socket.getOutputStream())

            output.write(byteArrayOf(0x05, 0x01, 0x00))
            output.flush()
            val greeting = readExact(input, 2)
            check(greeting[0] == 0x05.toByte() && greeting[1] == 0x00.toByte()) {
                "SOCKS5 handshake rejected"
            }

            val address = if (host.matches(Regex("\\d{1,3}(?:\\.\\d{1,3}){3}"))) {
                val bytes = InetAddress.getByName(host).address
                check(bytes.size == 4) { "Expected IPv4 test address" }
                byteArrayOf(0x01) + bytes
            } else {
                val bytes = host.toByteArray(Charsets.US_ASCII)
                byteArrayOf(0x03, bytes.size.toByte()) + bytes
            }
            output.write(byteArrayOf(0x05, 0x01, 0x00) + address +
                byteArrayOf((port shr 8).toByte(), port.toByte()))
            output.flush()

            val reply = readExact(input, 4)
            check(reply[0] == 0x05.toByte()) { "Invalid SOCKS5 response" }
            val replyCode = reply[1].toInt() and 0xff
            check(replyCode == 0) {
                val reason = when (replyCode) {
                    1 -> "general failure"
                    2 -> "connection not allowed"
                    3 -> "network unreachable"
                    4 -> "host unreachable"
                    5 -> "connection refused"
                    6 -> "TTL expired"
                    7 -> "command unsupported"
                    8 -> "address type unsupported"
                    else -> "unknown reply"
                }
                "SOCKS5 CONNECT failed, reply=$replyCode ($reason), target=$host:$port"
            }
            when (reply[3].toInt() and 0xff) {
                0x01 -> readExact(input, 6)
                0x03 -> {
                    val length = readExact(input, 1)[0].toInt() and 0xff
                    readExact(input, length + 2)
                }
                0x04 -> readExact(input, 18)
                else -> error("Unknown SOCKS5 address type")
            }
            return socket
        } catch (error: Exception) {
            runCatching { socket.close() }
            throw error
        }
    }

    private fun readExact(input: BufferedInputStream, count: Int): ByteArray {
        val result = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val read = input.read(result, offset, count - offset)
            check(read >= 0) { "Unexpected EOF during SOCKS5 handshake" }
            offset += read
        }
        return result
    }
}
