package com.vento.vpn.platform

import java.io.Closeable

/**
 * Owns a provisional parked descriptor through a single handover. This is
 * resource ownership, not VPN-policy authority: callers must independently
 * validate consent, exact source/generation, Android policy and replacement.
 * No packet handling, networking, state publication or production entry point.
 */
internal object NativeProviderParkedOwner {
    fun <D : Closeable, R> handover(
        sourceCurrent: () -> Boolean,
        independentPolicyCurrent: () -> Boolean,
        acquire: () -> D,
        verifyParked: (D) -> Unit,
        replaceAndVerify: () -> R
    ): R {
        fun requireCurrent() {
            check(sourceCurrent() && independentPolicyCurrent() && sourceCurrent()) {
                "Parked handover authorization retired"
            }
        }
        // Never acquire on an already cancelled request. Ownership is local
        // to the worker, including when a cancellation happens inside acquire.
        requireCurrent()
        return acquire().use { descriptor ->
            requireCurrent()
            verifyParked(descriptor)
            requireCurrent()
            val replacement = replaceAndVerify()
            requireCurrent()
            replacement
        }
    }
}
