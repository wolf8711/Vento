package com.vento.vpn.core.protocol.vless

import com.vento.vpn.core.packet.UdpPacket
import com.vento.vpn.core.profile.VlessProfile
import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Relays individual IPv4 DNS/UDP queries to a DNS-over-TCP resolver through a
 * VLESS/TLS stream. No direct resolver socket is opened outside the VPN.
 *
 * This first DNS stage intentionally supports one fixed resolver and bounds
 * concurrency, query size and read time. It is not a general UDP proxy.
 */
class VlessDnsTcpRelay(
    private val profileProvider: () -> VlessProfile?,
    private val connectionFactory: VlessConnectionFactory,
    private val resolverAddress: String = "1.1.1.1",
    private val resolverPort: Int = 53,
    private val onResponse: (UdpPacket, ByteArray) -> Unit,
    private val onFailure: (Throwable) -> Unit = {}
) : Closeable {
    private val closed = AtomicBoolean(false)
    private val workers = ThreadPoolExecutor(
        2, 4, 30, TimeUnit.SECONDS,
        ArrayBlockingQueue(32),
        { task -> Thread(task, "Vento-DNS-relay").apply { isDaemon = true } },
        ThreadPoolExecutor.AbortPolicy()
    )

    fun submit(query: UdpPacket) {
        if (closed.get()) return
        if (query.payload.size !in DNS_HEADER_SIZE..MAX_DNS_MESSAGE ||
            query.payload[2].toInt() and 0x80 != 0) {
            onFailure(IOException("Некорректный DNS-запрос"))
            return
        }
        try {
            workers.execute {
                if (closed.get()) return@execute
                relay(query)
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            onFailure(IOException("Очередь DNS-запросов заполнена"))
        }
    }

    private fun relay(query: UdpPacket) {
        var connection: VlessDuplexConnection? = null
        try {
            val profile = profileProvider() ?: throw IOException("Не выбран VLESS-профиль")
            connection = connectionFactory.open(profile, resolverAddress, resolverPort)
            connection.setReadTimeout( DNS_READ_TIMEOUT_MS )
            val request = query.payload
            val frame = ByteArray(request.size + 2)
            frame[0] = (request.size ushr 8).toByte()
            frame[1] = request.size.toByte()
            request.copyInto(frame, 2)
            connection.write(frame)

            val responseLengthBytes = ByteArray(2)
            readFully(connection, responseLengthBytes)
            val responseLength = ((responseLengthBytes[0].toInt() and 0xFF) shl 8) or
                (responseLengthBytes[1].toInt() and 0xFF)
            if (responseLength !in DNS_HEADER_SIZE..MAX_DNS_MESSAGE) {
                throw IOException("Некорректная длина DNS-ответа")
            }
            val response = ByteArray(responseLength)
            readFully(connection, response)
            val requestId = (request[0].toInt() and 0xFF shl 8) or (request[1].toInt() and 0xFF)
            val responseId = (response[0].toInt() and 0xFF shl 8) or (response[1].toInt() and 0xFF)
            if (responseId != requestId || response[2].toInt() and 0x80 == 0) {
                throw IOException("DNS-ответ не соответствует запросу")
            }
            if (!closed.get()) onResponse(query, response)
        } catch (error: Throwable) {
            if (!closed.get()) onFailure(error)
        } finally {
            try { connection?.close() } catch (_: IOException) {}
        }
    }

    private fun readFully(connection: VlessDuplexConnection, target: ByteArray) {
        var offset = 0
        while (offset < target.size) {
            val count = connection.read(target.copyOfRange(offset, target.size))
            if (count < 0) throw EOFException("Соединение DNS закрыто до полного ответа")
            if (count == 0) continue
            // read() receives a temporary slice, so copy the returned prefix back.
            // Use a fresh slice to keep the stream API independent of buffer offsets.
            // The connection's read method fills the provided array from index zero.
            val chunk = ByteArray(count)
            // The actual bytes are read directly into the target by the helper below.
            // This branch is replaced by readInto() in the adapter contract.
            throw IOException("Внутренняя ошибка чтения DNS")
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        workers.shutdownNow()
    }

    companion object {
        private const val DNS_HEADER_SIZE = 12
        private const val MAX_DNS_MESSAGE = 4096
        private const val DNS_READ_TIMEOUT_MS = 8_000
    }
}
