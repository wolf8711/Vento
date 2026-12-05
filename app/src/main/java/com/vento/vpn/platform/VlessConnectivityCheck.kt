package com.vento.vpn.platform

import android.util.Log
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * End-to-end probe through sing-box's loopback-only SOCKS endpoint.
 * SOCKS5 remote-DNS mode sends the hostname to sing-box; the app never
 * resolves the target hostname outside the VLESS outbound.
 */
internal object VlessConnectivityCheck {
    private const val TAG = "VentoConnectivity"
    private const val SOCKS_HOST = "127.0.0.1"
    private const val SOCKS_PORT = 20808
    private const val TARGET_HOST = "www.cloudflare.com"
    private const val TARGET_PORT = 443
    private const val TARGET_PATH = "/cdn-cgi/trace"
    private const val TIMEOUT_MS = 15_000

    data class Result(
        val dnsPassed: Boolean,
        val tcpPassed: Boolean,
        val tlsPassed: Boolean,
        val httpStatus: Int?,
        val responseBytes: Int,
        val failedStage: String? = null,
        val error: String? = null
    )

    fun run(): Result {
        var dnsPassed = false
        var tcpPassed = false
        var tlsPassed = false
        var status: Int? = null
        var responseBytes = 0
        var stage = "LOCAL_PROXY_CONNECT"
        try {
            // libbox may report service started just before its inbound accepts
            // connections. Retry the loopback SOCKS greeting with fresh sockets.
            var lastError: Exception? = null
            repeat(6) { attempt ->
                if (dnsPassed || lastError == null && attempt == 0) {
                    try {
                        Socket().use { tunnel ->
                            tunnel.connect(InetSocketAddress(SOCKS_HOST, SOCKS_PORT), 2_000)
                            tunnel.soTimeout = 4_000
                            val input = BufferedInputStream(tunnel.getInputStream())
                            val output = BufferedOutputStream(tunnel.getOutputStream())
                            stage = "SOCKS5_GREETING"
                            output.write(byteArrayOf(0x05, 0x01, 0x00))
                            output.flush()
                            val greeting = readExact(input, 2)
                            check(greeting[0] == 0x05.toByte() && greeting[1] == 0x00.toByte()) {
                                "SOCKS5 handshake rejected"
                            }
                            lastError = null
                            // Keep this socket and continue the remote CONNECT/TLS test.
                            stage = "SOCKS5_REMOTE_CONNECT"

                // CONNECT using ATYP=DOMAINNAME; DNS resolution is performed by sing-box.
                val hostBytes = TARGET_HOST.toByteArray(Charsets.US_ASCII)
                output.write(byteArrayOf(0x05, 0x01, 0x00, 0x03, hostBytes.size.toByte()))
                output.write(hostBytes)
                output.write(byteArrayOf((TARGET_PORT shr 8).toByte(), TARGET_PORT.toByte()))
                output.flush()

                val reply = readExact(input, 4)
                check(reply[0] == 0x05.toByte()) { "Invalid SOCKS5 response" }
                check(reply[1] == 0x00.toByte()) {
                    "SOCKS5 CONNECT failed, reply=${reply[1].toInt() and 0xff}"
                }
                when (reply[3].toInt() and 0xff) {
                    0x01 -> readExact(input, 4 + 2)
                    0x03 -> {
                        val length = readExact(input, 1)[0].toInt() and 0xff
                        readExact(input, length + 2)
                    }
                    0x04 -> readExact(input, 16 + 2)
                    else -> error("Unknown SOCKS5 address type")
                }
                dnsPassed = true
                tcpPassed = true

                val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                    .createSocket(tunnel, TARGET_HOST, TARGET_PORT, true) as SSLSocket
                ssl.soTimeout = TIMEOUT_MS
                val params = ssl.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                ssl.sslParameters = params
                ssl.startHandshake()
                tlsPassed = true

                val request = "GET $TARGET_PATH HTTP/1.1\r\n" +
                    "Host: $TARGET_HOST\r\n" +
                    "User-Agent: Vento-Connectivity-Check/1.0\r\n" +
                    "Accept: */*\r\n" +
                    "Connection: close\r\n\r\n"
                ssl.outputStream.write(request.toByteArray(Charsets.US_ASCII))
                ssl.outputStream.flush()

                val response = ssl.inputStream.readBytes()
                responseBytes = response.size
                val headerText = response.toString(Charsets.ISO_8859_1)
                val firstLine = headerText.substringBefore("\r\n")
                status = Regex("^HTTP/\\d(?:\\.\\d)?\\s+(\\d{3})")
                    .find(firstLine)?.groupValues?.get(1)?.toIntOrNull()
                check(status != null) { "HTTPS response has no valid HTTP status" }
                check(status == 200) { "HTTPS returned HTTP $status instead of 200" }
                check(responseBytes > 0) { "HTTPS response body is empty" }
                ssl.close()
                        }
                    } catch (error: Exception) {
                        lastError = error
                        if (attempt < 5) Thread.sleep(500)
                    }
                }
            }
            if (lastError != null) throw lastError
            return Result(dnsPassed, tcpPassed, tlsPassed, status, responseBytes)
        } catch (error: Exception) {
            Log.w(TAG, "VLESS connectivity probe failed at $stage", error)
            return Result(
                dnsPassed, tcpPassed, tlsPassed, status, responseBytes,
                stage, "${error.javaClass.simpleName}: ${error.message ?: "no details"}"
            )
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
