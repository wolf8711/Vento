package com.vento.vpn.platform

import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Verifies traffic from the Android app process after the full TUN route is active.
 * Unlike VlessConnectivityCheck, this does not use the local SOCKS inbound:
 * sockets and system DNS must traverse Android's VPN route.
 */
internal object FullRouteConnectivityCheck {
    private const val PORT = 443
    private const val TIMEOUT_MS = 4_000

    data class Result(
        val dnsPassed: Boolean,
        val tcpPassed: Boolean,
        val tlsPassed: Boolean,
        val httpStatus: Int?,
        val responseBytes: Int,
        val failedStage: String? = null,
        val error: String? = null
    ) {
        val passed: Boolean
            get() = dnsPassed && tcpPassed && tlsPassed &&
                httpStatus in 200..399 && responseBytes > 0
    }

    fun run(cancelled: () -> Boolean = { false }): Result {
        var dns = false
        var tcp = false
        var tls = false
        var status: Int? = null
        var bytes = 0
        var stage = "SYSTEM_DNS"
        var lastError: Exception? = null

        for ((host, path) in listOf(
            "www.cloudflare.com" to "/cdn-cgi/trace",
            "www.google.com" to "/robots.txt",
            "example.com" to "/"
        )) {
            try {
                if (cancelled() || Thread.currentThread().isInterrupted) {
                    stage = "CANCELLED"
                    break
                }
                stage = "SYSTEM_DNS:$host"
                val addresses = InetAddress.getAllByName(host)
                check(addresses.isNotEmpty()) { "DNS returned no addresses for $host" }
                dns = true

                stage = "VPN_TCP:$host"
                val plain = connectFullRouteAddresses(
                    interleaveFullRouteAddresses(addresses.toList()), TIMEOUT_MS,
                    cancelled = cancelled,
                    open = { Socket() },
                    connect = { socket, address, timeout ->
                        socket.soTimeout = timeout
                        socket.connect(InetSocketAddress(address, PORT), timeout)
                    }
                )
                tcp = true
                plain.use {
                    if (cancelled() || Thread.currentThread().isInterrupted) {
                        throw java.io.InterruptedIOException("VPN connection cancelled")
                    }
                    stage = "VPN_TLS:$host"
                    val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                        .createSocket(plain, host, PORT, true) as SSLSocket
                    ssl.use { secure ->
                        secure.soTimeout = TIMEOUT_MS
                        secure.sslParameters = secure.sslParameters.apply {
                            endpointIdentificationAlgorithm = "HTTPS"
                        }
                        secure.startHandshake()
                        tls = true

                        stage = "VPN_HTTPS:$host"
                        val request = "GET $path HTTP/1.1\r\n" +
                            "Host: $host\r\n" +
                            "User-Agent: Vento-FullRoute-Check/1.0\r\n" +
                            "Accept: */*\r\n" +
                            "Connection: close\r\n\r\n"
                        secure.outputStream.write(request.toByteArray(Charsets.US_ASCII))
                        secure.outputStream.flush()

                        val header = readHeaders(secure)
                        val firstLine = header.toString(Charsets.ISO_8859_1).substringBefore("\r\n")
                        val code = Regex("^HTTP/\\d(?:\\.\\d)?\\s+(\\d{3})")
                            .find(firstLine)?.groupValues?.get(1)?.toIntOrNull()
                        check(code != null && code in 200..399) { "Invalid HTTPS status: $firstLine" }
                        val payload = ByteArray(2048)
                        val count = secure.inputStream.read(payload)
                        check(count > 0) { "HTTPS returned no response body (status=$code)" }
                        if (cancelled() || Thread.currentThread().isInterrupted) {
                            throw java.io.InterruptedIOException("VPN connection cancelled")
                        }
                        status = code
                        bytes = count
                    }
                }
                if (status != null) {
                    if (cancelled() || Thread.currentThread().isInterrupted) {
                        status = null
                        bytes = 0
                        stage = "CANCELLED"
                        break
                    }
                    return Result(dns, tcp, tls, status, bytes)
                }
            } catch (error: Exception) {
                lastError = error
                if (cancelled() || Thread.currentThread().isInterrupted) {
                    stage = "CANCELLED"
                    break
                }
                if (TlsTrustFailure.isTrustChainFailure(error)) {
                    stage = "VPN_TLS_CERTIFICATE_TRUST:$host"
                    // Do not retry other hosts after Android rejects the CA chain.
                    // Certificate and hostname verification remain fully enabled.
                    break
                }
                // For DNS, TCP, timeout, and HTTP failures, try another independent host.
            }
        }
        return Result(
            dns, tcp, tls, status, bytes, stage,
            lastError?.let { "${it.javaClass.simpleName}: ${it.message ?: "no details"}" }
                ?: "No HTTPS test target succeeded"
        )
    }

    private fun readHeaders(socket: SSLSocket): ByteArray {
        val input = socket.inputStream
        val output = ByteArrayOutputStream()
        var matched = 0
        val end = byteArrayOf(13, 10, 13, 10)
        while (output.size() < 16 * 1024) {
            val value = input.read()
            check(value >= 0) { "Connection closed before HTTPS headers" }
            output.write(value)
            matched = when {
                value == (end[matched].toInt() and 0xff) -> matched + 1
                value == 13 -> 1
                else -> 0
            }
            if (matched == end.size) return output.toByteArray()
        }
        throw IllegalStateException("HTTPS headers exceed 16 KiB")
    }
}
