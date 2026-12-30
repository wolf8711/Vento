package com.vento.vpn.platform

import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

/** In-memory command authority. No provider data, credentials or token survives
 * process death. Cancellation permits only the owner's cleanup STOP; external
 * commands revoke even that authority until the old worker has exited. */
internal class AutoRunRegistry {
    internal class Lease internal constructor(
        val id: String,
        val cancelled: AtomicBoolean,
        val scoped: Boolean
    ) {
        internal var revoked = false
    }

    data class UiState(val busy: Boolean = false, val scoped: Boolean = false, val message: String = "")

    private val lock = Any()
    private var owner: Lease? = null
    private val changes = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = changes

    fun acquire(cancelled: AtomicBoolean, scoped: Boolean): Lease? = synchronized(lock) {
        if (owner != null || cancelled.get()) return@synchronized null
        Lease(UUID.randomUUID().toString(), cancelled, scoped).also {
            owner = it
            changes.value = UiState(true, scoped, "AUTO: подготовка кандидатов…")
        }
    }

    fun busy(): Boolean = synchronized(lock) { owner != null }
    fun hasAuthority(): Boolean = synchronized(lock) { owner?.revoked == false }

    fun mayStart(id: String): Boolean = synchronized(lock) {
        owner?.let { it.id == id && !it.revoked && !it.cancelled.get() } == true
    }

    /** Serialize the final accepted winner's UI metadata with external OFF/revocation.
     * The block must be bounded and must not invoke callbacks or native/network operations. */
    fun withStartAuthority(lease: Lease, block: () -> Boolean): Boolean = synchronized(lock) {
        owner === lease && !lease.revoked && !lease.cancelled.get() && block()
    }

    fun mayStop(id: String): Boolean = synchronized(lock) {
        owner?.let { it.id == id && !it.revoked } == true
    }

    fun owns(lease: Lease): Boolean = synchronized(lock) { owner === lease && !lease.revoked }

    fun cancel(message: String): Boolean = synchronized(lock) {
        val current = owner ?: return@synchronized false
        current.cancelled.set(true)
        changes.value = UiState(true, current.scoped, message)
        true
    }

    fun revoke() = synchronized(lock) {
        owner?.let {
            it.revoked = true
            it.cancelled.set(true)
            changes.value = UiState(true, it.scoped, "AUTO: остановка по внешней команде…")
        }
    }

    fun progress(lease: Lease, message: String) = synchronized(lock) {
        if (owner === lease && !lease.revoked && !lease.cancelled.get())
            changes.value = UiState(true, lease.scoped, message)
    }

    /** Atomically close the cancellation window. A late cancel of a just
     * accepted winner retains the lease until its own STOP has been sent. */
    fun release(lease: Lease, message: String, successRequiresCleanup: Boolean = false): Boolean = synchronized(lock) {
        if (owner === lease) {
            if (successRequiresCleanup && lease.cancelled.get() && !lease.revoked) return@synchronized false
            val finalMessage = if (lease.revoked) "AUTO отменён внешней командой" else message
            owner = null
            changes.value = UiState(message = finalMessage)
        }
        true
    }
}

internal val autoRuns = AutoRunRegistry()
