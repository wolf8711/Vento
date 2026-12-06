package com.vento.vpn.platform

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FullRouteConnectivityCheckTest {
    @Test
    fun connectedRequiresDnsTcpTlsHttpAndPayload() {
        assertTrue(
            FullRouteConnectivityCheck.Result(
                dnsPassed = true,
                tcpPassed = true,
                tlsPassed = true,
                httpStatus = 200,
                responseBytes = 1
            ).passed
        )
    }

    @Test
    fun headersWithoutPayloadAreNotEnough() {
        assertFalse(
            FullRouteConnectivityCheck.Result(
                dnsPassed = true,
                tcpPassed = true,
                tlsPassed = true,
                httpStatus = 200,
                responseBytes = 0
            ).passed
        )
    }

    @Test
    fun missingDnsOrTcpOrTlsCannotPass() {
        assertFalse(result(dns = false).passed)
        assertFalse(result(tcp = false).passed)
        assertFalse(result(tls = false).passed)
    }

    @Test
    fun unsuccessfulHttpStatusCannotPass() {
        assertFalse(result(status = 503).passed)
    }

    private fun result(
        dns: Boolean = true,
        tcp: Boolean = true,
        tls: Boolean = true,
        status: Int? = 200
    ) = FullRouteConnectivityCheck.Result(
        dnsPassed = dns,
        tcpPassed = tcp,
        tlsPassed = tls,
        httpStatus = status,
        responseBytes = 64
    )
}
