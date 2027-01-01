package com.vento.vpn.core.protocol.vless

import com.vento.vpn.core.packet.TcpFlowKey
import com.vento.vpn.core.profile.VlessProfile
import java.io.Closeable
import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Owns one independent VLESS TCP stream for each intercepted TCP flow.
 *
 * This component deliberately starts at an already identified TCP flow. It does
 * not synthesize the client-side SYN/SYN-ACK handshake or implement TCP
 * retransmission/window management; those belong to the TUN TCP bridge.
 */
class VlessTcpFlowDispatcher(
    private val profileProvider: () -> VlessProfile?,
    private val connectionFactory: VlessConnectionFactory,
    private val onData: (TcpFlowKey, ByteArray) -> Unit,
    private val onClosed: (TcpFlowKey, Throwable?) -> Unit = { _, _ -> },
    private val maxFlows: Int = 128,
    private val onReady: (TcpFlowKey) -> Unit = {}
) : Closeable {
    private data class Entry(
        val closed: AtomicBoolean = AtomicBoolean(false),
        @Volatile var connection: VlessDuplexConnection? = null,
        val writeLock: Any = Any()
    )

    private val entries = ConcurrentHashMap<TcpFlowKey, Entry>()
    private val workers: ExecutorService = Executors.newCachedThreadPool { task ->
        Thread(task, "Vento-VLESS-flow").apply { isDaemon = true }
    }
    private val lifecycleLock = Any()
    private val stopped = AtomicBoolean(false)

    init {
        require(maxFlows > 0) { "maxFlows must be positive" }
    }

    /** Starts a separate VLESS connection for this flow. Returns false if rejected. */
    fun open(key: TcpFlowKey): Boolean {
        val entry = Entry()
        synchronized(lifecycleLock) {
            if (stopped.get() || entries.size >= maxFlows || entries.putIfAbsent(key, entry) != null) {
                return false
            }
        }
        try {
            workers.execute { runFlow(key, entry) }
        } catch (error: RuntimeException) {
            // The close path may already have retired this exact entry.
            finish(key, entry, error)
            return false
        }
        return true
    }

    /**
     * Sends application bytes to the remote destination through the flow's VLESS
     * stream. Returns false until the TLS/VLESS connection is ready or after close.
     */
    fun send(key: TcpFlowKey, bytes: ByteArray): Boolean {
        if (bytes.isEmpty()) return true
        val entry = entries[key] ?: return false
        val connection = entry.connection ?: return false
        if (entry.closed.get()) return false
        return try {
            synchronized(entry.writeLock) {
                if (entry.closed.get()) return false
                connection.write(bytes)
            }
            true
        } catch (error: IOException) {
            finish(key, entry, error)
            false
        }
    }

    /** Half-closes only the application-to-server direction; response reads remain active. */
    fun shutdownOutput(key: TcpFlowKey): Boolean {
        val entry = entries[key] ?: return false
        val connection = entry.connection ?: return false
        if (entry.closed.get()) return false
        return try {
            synchronized(entry.writeLock) {
                if (entry.closed.get()) return false
                connection.shutdownOutput()
            }
            true
        } catch (error: IOException) {
            finish(key, entry, error)
            false
        }
    }

    fun activeFlowCount(): Int = entries.size

    /** Closes one intercepted TCP flow and its protected upstream socket. */
    fun closeFlow(key: TcpFlowKey) {
        entries[key]?.let { finish(key, it, null) }
    }

    private fun runFlow(key: TcpFlowKey, entry: Entry) {
        var failure: Throwable? = null
        try {
            if (entry.closed.get() || stopped.get()) return
            val profile = profileProvider() ?: throw IOException("Не выбран VLESS-профиль")
            val destination = InetAddress.getByAddress(parseIpv4(key.remoteAddress)).hostAddress
                ?: throw IOException("Не удалось определить IPv4-адрес назначения")
            val connection = connectionFactory.open(profile, destination, key.remotePort)
            val published = synchronized(lifecycleLock) {
                if (entry.closed.get() || stopped.get() || entries[key] !== entry) false
                else {
                    entry.connection = connection
                    true
                }
            }
            if (!published) {
                connection.close()
                return
            }
            if (!entry.closed.get()) onReady(key)
            val buffer = ByteArray(STREAM_BUFFER_SIZE)
            while (!entry.closed.get() && !stopped.get()) {
                val count = connection.read(buffer)
                if (count < 0) break
                if (count == 0) continue
                onData(key, buffer.copyOf(count))
            }
        } catch (error: Throwable) {
            failure = error
        } finally {
            finish(key, entry, failure)
        }
    }

    private fun finish(key: TcpFlowKey, entry: Entry, cause: Throwable?) {
        val connection = synchronized(lifecycleLock) {
            if (!entry.closed.compareAndSet(false, true)) return
            entries.remove(key, entry)
            // Socket publication and retirement are atomic. A late factory
            // result belongs to the worker and will be closed without publishing.
            entry.connection.also { entry.connection = null }
        }
        try {
            connection?.close()
        } catch (_: IOException) {
            // Preserve the original flow result.
        }
        onClosed(key, cause)
    }

    override fun close() {
        val snapshot = synchronized(lifecycleLock) {
            if (!stopped.compareAndSet(false, true)) return
            // Every map mutation holds the same lock. Kotlin toList() may
            // otherwise observe size=1, followed by an empty iterator on EOF.
            entries.entries.map { it.key to it.value }
        }
        try {
            snapshot.forEach { (key, entry) -> finish(key, entry, null) }
        } finally {
            workers.shutdownNow()
        }
    }

    private fun parseIpv4(value: String): ByteArray {
        val parts = value.split('.')
        require(parts.size == 4) { "Only IPv4 TCP destinations are supported" }
        return ByteArray(4) { index ->
            val part = parts[index].toIntOrNull()
                ?: throw IllegalArgumentException("Invalid IPv4 destination")
            require(part in 0..255) { "Invalid IPv4 destination" }
            part.toByte()
        }
    }

    companion object {
        private const val STREAM_BUFFER_SIZE = 16 * 1024
    }
}

/** Minimal blocking duplex stream, allowing deterministic tests without real servers. */
interface VlessDuplexConnection : Closeable {
    @Throws(IOException::class) fun read(buffer: ByteArray): Int
    @Throws(IOException::class) fun write(bytes: ByteArray)
    /** Stops writes while preserving reads from the remote endpoint. */
    @Throws(IOException::class) fun shutdownOutput() {}
    /** Applies a bounded read timeout where the transport supports it. */
    @Throws(IOException::class) fun setReadTimeout(timeoutMs: Int) {}
}

fun interface VlessConnectionFactory {
    @Throws(IOException::class)
    fun open(profile: VlessProfile, destinationHost: String, destinationPort: Int): VlessDuplexConnection
}

/** Production adapter around the existing verified TLS + VLESS handshake client. */
class SocketVlessConnectionFactory(
    private val protectSocket: (Socket) -> Boolean
) : VlessConnectionFactory {
    override fun open(
        profile: VlessProfile,
        destinationHost: String,
        destinationPort: Int
    ): VlessDuplexConnection {
        val socket = VlessTcpTlsClient(protectSocket).connect(profile, destinationHost, destinationPort)
        return object : VlessDuplexConnection {
            override fun read(buffer: ByteArray): Int = socket.inputStream.read(buffer)
            override fun write(bytes: ByteArray) {
                socket.outputStream.write(bytes)
                socket.outputStream.flush()
            }
            override fun shutdownOutput() = socket.shutdownOutput()
            override fun setReadTimeout(timeoutMs: Int) { socket.soTimeout = timeoutMs }
            override fun close() = socket.close()
        }
    }
}
