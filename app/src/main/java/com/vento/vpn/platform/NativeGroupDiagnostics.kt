package com.vento.vpn.platform

import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import io.nekohasekai.libbox.CommandClientHandler
import io.nekohasekai.libbox.ConnectionEvents
import io.nekohasekai.libbox.DnsQuery
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LogIterator
import io.nekohasekai.libbox.OutboundGroupIterator
import io.nekohasekai.libbox.OutboundGroupItemIterator
import io.nekohasekai.libbox.StatusMessage
import io.nekohasekai.libbox.StringIterator

/**
 * Per-generation post-flow diagnostics. The connection stream has no authority
 * to admit a payload or establish the VPN's current network. Register only
 * a socket whose source/route is independently checked by the caller.
 * No raw tuple, profile identifier, native ID or remote address is logged.
 */
internal class NativeGroupDiagnostics(
    private val generation: Long,
    plan: NativeProviderCatalogPlan.Plan
) : CommandClientHandler {
    private val witness = NativeProviderCatalogPlan.openTerminalWitness(plan, generation)
    private val ready = CountDownLatch(1)
    private var initialSnapshot = false
    private var stopped = false
    @Volatile var error: String? = null
        private set

    @Synchronized private fun failStream(reason: String) {
        if (stopped || error != null) return
        error = reason
        witness.invalidate()
        ready.countDown()
    }

    override fun connected() {}
    @Synchronized override fun disconnected(message: String) { failStream("disconnected") }

    @Synchronized fun stop() {
        stopped = true
        witness.invalidate()
        ready.countDown()
    }

    fun awaitReady(timeoutMs: Long): Boolean {
        require(timeoutMs in 1..10_000)
        try {
            if (!ready.await(timeoutMs, TimeUnit.MILLISECONDS)) return false
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            return false
        }
        return synchronized(this) { initialSnapshot && !stopped && error == null }
    }

    @Synchronized fun isCurrent(): Boolean = initialSnapshot && !stopped && error == null

    @Synchronized fun expect(tuple: NativeGroupTerminalWitness.Tuple): Boolean =
        initialSnapshot && !stopped && error == null && tuple.source.address.size == 4 &&
            tuple.target.address.size == 4 && witness.expect(generation, tuple)

    @Synchronized private fun consume(tuple: NativeGroupTerminalWitness.Tuple): NativeGroupTerminalWitness.Match? =
        if (stopped || error != null) null else witness.consume(generation, tuple)

    @Synchronized internal fun claimUdpCloseId(tuple: NativeGroupTerminalWitness.Tuple): String? =
        if (stopped || error != null || !initialSnapshot) null else witness.claimUdpCloseId(generation, tuple)

    fun awaitClosed(tuple: NativeGroupTerminalWitness.Tuple): NativeGroupTerminalWitness.Match? {
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(2500)
        while (System.nanoTime() < deadline && !Thread.currentThread().isInterrupted) {
            if (synchronized(this) { stopped || error != null }) return null
            consume(tuple)?.let { return it }
            try { Thread.sleep(25L) } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return null
            }
        }
        return null
    }

    /** The initial reset is a readiness boundary, never historic flow proof.
     * A later reset irrevocably invalidates the generation. */
    @Synchronized internal fun acceptBatch(reset: Boolean): Boolean {
        if (stopped || error != null) return false
        if (reset) {
            if (initialSnapshot) failStream("unexpected stream reset")
            else { initialSnapshot = true; ready.countDown() }
            return false
        }
        if (!initialSnapshot) { failStream("missing initial reset"); return false }
        return true
    }

    override fun clearLogs() {}
    override fun setDefaultLogLevel(level: Int) {}
    override fun initializeClashMode(modeList: StringIterator?, currentMode: String?) {}
    override fun updateClashMode(newMode: String?) {}
    override fun writeLogs(messageList: LogIterator?) {}
    override fun writeStatus(message: StatusMessage?) {}
    override fun writeGroups(groups: OutboundGroupIterator?) {}
    override fun writeOutbounds(outbounds: OutboundGroupItemIterator?) {}
    override fun writeDNSQuery(query: DnsQuery?) {}

    @Synchronized internal fun diagnosticState(tuple: NativeGroupTerminalWitness.Tuple): String =
        if (stopped || error != null) "inactive" else witness.diagnosticState(generation, tuple)

    private fun strings(it: StringIterator?): List<String> = buildList {
        while (it != null && it.hasNext()) {
            require(size < 32) { "Oversized diagnostic chain" }
            add(it.next())
        }
    }

    @Synchronized override fun writeConnectionEvents(message: ConnectionEvents?) {
        if (message == null || stopped || error != null) return
        try {
            if (!acceptBatch(message.getReset())) return
            val events = message.iterator()
            while (events.hasNext()) {
                val e = events.next()
                val type = e.getType().toLong()
                if (type != Libbox.ConnectionEventNew && type != Libbox.ConnectionEventClosed) continue
                val c = e.getConnection() ?: continue
                val tuple = parseTuple(c.getSource(), c.getDestination(), c.getNetwork()) ?: continue
                // Ignore all traffic other than exact registered diagnostics.
                // No application-wide connection tracking or log is created.
                if (witness.diagnosticState(generation, tuple) == "unregistered") continue
                if (c.getID() != e.getID()) { failStream("native event ID mismatch"); return }
                if (type == Libbox.ConnectionEventNew) {
                    witness.observeNew(generation, tuple, c.getID(), c.getInbound(), c.getInboundType(), c.getNetwork())
                } else {
                    witness.observeTerminal(generation, NativeGroupTerminalWitness.Terminal(
                        c.getID(), tuple, c.getOutbound(), strings(c.chain()), strings(c.detour()),
                        c.getInbound(), c.getInboundType(), c.getNetwork(), c.getUplinkTotal(),
                        c.getDownlinkTotal(), c.getClosedAt()))
                }
            }
        } catch (_: Exception) { failStream("invalid connection event") }
    }

    companion object {
        internal fun parseTuple(source: String, target: String, network: String = "tcp"): NativeGroupTerminalWitness.Tuple? {
            val kind = NativeGroupTerminalWitness.Network.entries.singleOrNull { it.wire == network } ?: return null
            val a = endpoint(source) ?: return null
            val b = endpoint(target) ?: return null
            if (a.first.address.size != b.first.address.size) return null
            return NativeGroupTerminalWitness.Tuple(a.first, a.second, b.first, b.second, kind)
        }

        // Accept numeric IPv4 only in this staging bridge: the exact Android
        // matrix exercised IPv4. No resolver, scope stripping or host aliases.
        private fun endpoint(raw: String): Pair<InetAddress, Int>? {
            if (raw.length > 32 || raw.count { it == ':' } != 1) return null
            val split = raw.lastIndexOf(':')
            if (split <= 0) return null
            val host = raw.substring(0, split)
            if (host.any { it !in "0123456789." }) return null
            val address = numericVpnAddress(host) ?: return null
            val portText = raw.substring(split + 1)
            if (portText.isEmpty() || portText.length > 5 || portText.startsWith('0') ||
                portText.any { it !in '0'..'9' }) return null
            val port = portText.toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
            return address to port
        }
    }
}


