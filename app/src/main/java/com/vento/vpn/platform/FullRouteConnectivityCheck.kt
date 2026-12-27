package com.vento.vpn.platform

import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.io.InterruptedIOException
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** Only resolved addresses allowed by the effective DNS strategy. */
internal fun orderFullRouteAddresses(addresses: List<InetAddress>, strategy: String?): List<InetAddress> {
    val v4 = addresses.filterNot { it is Inet6Address }
    val v6 = addresses.filter { it is Inet6Address }
    return when (strategy) {
        "ipv4_only" -> v4
        "ipv6_only" -> v6
        "prefer_ipv4" -> interleaveFullRouteAddresses(v4 + v6)
        "prefer_ipv6" -> interleaveFullRouteAddresses(v6 + v4)
        else -> interleaveFullRouteAddresses(addresses)
    }
}

/**
 * Verifies traffic from the Android app process after the full TUN route is active.
 * The service supplies DNS and socket factories bound to that VPN Network, never
 * the headless SOCKS listener or a physical fallback.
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

    private class AddressFailure(
        val result: Result,
        cause: Throwable
    ) : IOException(cause.message, cause)

    private class Attempt<R : Closeable>(val resource: R) : Closeable {
        var result: Result? = null
        override fun close() = resource.close()
    }

    /**
     * The old race stopped after TCP connected; a fast but broken TLS/HTTPS
     * path then prevented the alternative IP from being tested. Race complete
     * acceptance, always within the original TCP + TLS + HTTP budget.
     */
    internal fun <R : Closeable> verifyResolvedAddresses(
        addresses: List<InetAddress>,
        timeoutMillis: Int,
        staggerMillis: Long = 250L,
        cancelled: () -> Boolean = { false },
        open: () -> R,
        verify: (R, InetAddress, Int) -> Result
    ): Result = connectFullRouteAddresses(
        addresses, timeoutMillis, staggerMillis, cancelled,
        extraBudgetMillis = timeoutMillis.toLong() * 2,
        abortOnFailure = TlsTrustFailure::isTrustChainFailure,
        open = { Attempt(open()) },
        connect = { attempt, address, timeout ->
            val result = verify(attempt.resource, address, timeout)
            if (!result.passed) throw AddressFailure(result, IOException(result.error ?: "Incomplete HTTPS proof"))
            attempt.result = result
        }
    ).use { checkNotNull(it.result) }

    fun run(
        dnsStrategy: String? = null,
        resolve: (String) -> Array<InetAddress> = { host -> InetAddress.getAllByName(host) },
        openSocket: () -> Socket = { Socket() },
        cancelled: () -> Boolean = { false }
    ): Result {
        var latest = Result(false, false, false, null, 0)
        var stage = "SYSTEM_DNS"
        var lastError: Exception? = null
        for ((host, path) in listOf(
            "www.cloudflare.com" to "/cdn-cgi/trace",
            "www.google.com" to "/robots.txt",
            "example.com" to "/"
        )) {
            try {
                ensureCurrent(cancelled)
                stage = "SYSTEM_DNS:$host"
                val addresses = orderFullRouteAddresses(resolve(host).toList(), dnsStrategy)
                check(addresses.isNotEmpty()) { "DNS returned no addresses allowed by the IP strategy for $host" }
                latest = Result(true, false, false, null, 0)
                ensureCurrent(cancelled)
                stage = "VPN_ADDRESS_RACE:$host"
                val result = verifyResolvedAddresses(addresses, TIMEOUT_MS, cancelled = cancelled,
                    open = openSocket,
                    verify = { socket, address, timeout ->
                        verifyAddress(socket, address, host, path, timeout, cancelled)
                    })
                ensureCurrent(cancelled)
                return result
            } catch (error: Exception) {
                lastError = error
                if (cancelled() || Thread.currentThread().isInterrupted) {
                    stage = "CANCELLED"
                    break
                }
                val addressFailure = generateSequence<Throwable>(error) { it.cause }
                    .filterIsInstance<AddressFailure>().firstOrNull()
                if (addressFailure != null) {
                    latest = addressFailure.result
                    stage = latest.failedStage ?: stage
                }
                if (TlsTrustFailure.isTrustChainFailure(error)) {
                    stage = "VPN_TLS_CERTIFICATE_TRUST:$host"
                    // Keep the original fail-closed certificate policy on all address races.
                    break
                }
                // Independent test targets are still tried for ordinary reachability failures.
            }
        }
        return latest.copy(httpStatus = null, responseBytes = 0, failedStage = stage,
            error = lastError?.let { "${it.javaClass.simpleName}: ${it.message ?: "no details"}" }
                ?: "No HTTPS test target succeeded")
    }

    private fun verifyAddress(
        plain: Socket, address: InetAddress, host: String, path: String, timeoutMillis: Int,
        cancelled: () -> Boolean
    ): Result {
        var tcp = false
        var tls = false
        var stage = "VPN_TCP:$host"
        try {
            ensureCurrent(cancelled)
            plain.soTimeout = timeoutMillis
            plain.connect(InetSocketAddress(address, PORT), timeoutMillis)
            tcp = true
            ensureCurrent(cancelled)
            stage = "VPN_TLS:$host"
            // Same DNS hostname, SNI and Android trust/hostname verification as before.
            val ssl = (SSLSocketFactory.getDefault() as SSLSocketFactory)
                .createSocket(plain, host, PORT, true) as SSLSocket
            ssl.use { secure ->
                secure.soTimeout = timeoutMillis
                secure.sslParameters = secure.sslParameters.apply {
                    endpointIdentificationAlgorithm = "HTTPS"
                }
                secure.startHandshake()
                tls = true
                ensureCurrent(cancelled)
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
                ensureCurrent(cancelled)
                return Result(true, tcp, tls, code, count)
            }
        } catch (error: Exception) {
            throw AddressFailure(Result(true, tcp, tls, null, 0, stage, error.message), error)
        }
    }

    private fun ensureCurrent(cancelled: () -> Boolean) {
        if (cancelled() || Thread.currentThread().isInterrupted) {
            throw InterruptedIOException("VPN connection cancelled")
        }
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
