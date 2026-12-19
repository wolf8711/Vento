package com.vento.vpn.platform

import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Owns one blocking reader for an Android TUN descriptor.
 *
 * TUN reads are packet-oriented: each successful read yields one IP packet.
 * The callback must not retain the reusable buffer; it receives a copy.
 * Packet writes are serialized because a TUN descriptor is shared by all flows.
 *
 * LEGACY — not used by production [com.vento.vpn.platform.VentoVpnService].
 * Packet processing is owned by libbox via [com.vento.vpn.platform.SingBoxEngine].
 * Do not start this class from the VPN service path.
 */
@Deprecated(
    message = "Legacy hand-written path; production uses SingBoxEngine/libbox",
    level = DeprecationLevel.WARNING
)
internal class TunPacketPump(
    private val descriptor: ParcelFileDescriptor,
    private val onPacket: (ByteArray) -> Unit,
    private val onFailure: (IOException) -> Unit
) {
    private val running = AtomicBoolean(false)
    private val writeLock = Any()
    private val input by lazy { FileInputStream(descriptor.fileDescriptor) }
    private val output by lazy { FileOutputStream(descriptor.fileDescriptor) }
    private var reader: Thread? = null

    fun start() {
        check(running.compareAndSet(false, true)) { "TUN packet pump already started" }
        reader = Thread(::readLoop, "Vento-TUN-reader").apply {
            isDaemon = true
            start()
        }
    }

    /** Writes exactly one complete IP packet back into TUN. */
    @Throws(IOException::class)
    fun writePacket(packet: ByteArray) {
        check(running.get()) { "TUN packet pump is not running" }
        require(packet.isNotEmpty()) { "Empty IP packet" }
        synchronized(writeLock) {
            output.write(packet)
            output.flush()
        }
    }

    private fun readLoop() {
        val buffer = ByteArray(MAX_PACKET_SIZE)
        try {
            while (running.get()) {
                val count = input.read(buffer)
                if (count < 0) break
                if (count == 0) continue
                onPacket(buffer.copyOf(count))
            }
        } catch (error: IOException) {
            if (running.get()) onFailure(error)
        } catch (error: RuntimeException) {
            if (running.get()) onFailure(IOException("TUN packet callback failed", error))
        } finally {
            running.set(false)
        }
    }

    fun stop() {
        running.set(false)
        try {
            descriptor.close() // unblocks a pending read
        } catch (_: IOException) {
            // Idempotent shutdown.
        }
        reader?.takeIf { it !== Thread.currentThread() }?.join(STOP_JOIN_MS)
        reader = null
    }

    companion object {
        private const val MAX_PACKET_SIZE = 65_535
        private const val STOP_JOIN_MS = 1_000L
    }
}
