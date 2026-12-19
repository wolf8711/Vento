package com.vento.vpn.platform

import java.security.cert.CertPathBuilderException
import java.security.cert.CertPathValidatorException

/**
 * Identifies trust-chain failures that are independent of the selected VPN server.
 * This never disables TLS verification; it only avoids retrying other public test
 * hosts after Android has already rejected the certificate chain.
 */
internal object TlsTrustFailure {
    fun isTrustChainFailure(error: Throwable): Boolean {
        val visited = java.util.Collections.newSetFromMap(
            java.util.IdentityHashMap<Throwable, Boolean>()
        )
        var current: Throwable? = error
        while (current != null && visited.add(current)) {
            if (current is CertPathValidatorException || current is CertPathBuilderException) {
                return true
            }
            val message = current.message.orEmpty().lowercase()
            if (
                "unknown authority" in message ||
                "trust anchor" in message ||
                "unable to find valid certification path" in message ||
                "certification path" in message ||
                "cert path validation" in message ||
                "self signed certificate in certificate chain" in message ||
                "self-signed certificate" in message
            ) {
                return true
            }
            current = current.cause
        }
        return false
    }
}
