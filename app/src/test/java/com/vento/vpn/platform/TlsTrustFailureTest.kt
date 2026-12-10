package com.vento.vpn.platform

import java.net.SocketTimeoutException
import java.security.cert.CertPathValidatorException
import javax.net.ssl.SSLPeerUnverifiedException
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class TlsTrustFailureTest {
    @Test
    fun recognizesUnknownAuthorityCertificatePathFailure() {
        assertTrue(TlsTrustFailure.isTrustChainFailure(
            CertPathValidatorException("Trust anchor for certification path not found")
        ))
    }

    @Test
    fun recognizesNestedTrustChainFailure() {
        val cause = CertPathValidatorException("unable to find valid certification path")
        assertTrue(TlsTrustFailure.isTrustChainFailure(
            IllegalStateException("TLS handshake failed", cause)
        ))
    }

    @Test
    fun doesNotClassifyNetworkTimeoutAsTrustFailure() {
        assertFalse(TlsTrustFailure.isTrustChainFailure(
            SocketTimeoutException("Read timed out")
        ))
    }

    @Test
    fun doesNotClassifyHostnameMismatchAsUnknownAuthority() {
        assertFalse(TlsTrustFailure.isTrustChainFailure(
            SSLPeerUnverifiedException("Hostname example.com not verified")
        ))
    }
}
