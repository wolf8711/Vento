package com.vento.vpn.core.protocol.vless

import com.vento.vpn.core.packet.UdpPacket
import com.vento.vpn.core.profile.VlessProfile
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class VlessDnsTcpRelayTest {
    private val profile = VlessProfile(
        id = "00000000-0000-0000-0000-000000000001",
        server = "vpn.example", port = 443, name = "test",
        network = "tcp", security = "tls", flow = null,
        serverName = "vpn.example", fingerprint = null,
        publicKey = null, shortId = null, spiderX = null,
        path = null, hostHeader = null, serviceName = null,
        alpn = emptyList(), allowInsecure = false
    )

    @Test
    fun sendsDnsOverTcpInsideVlessAndReturnsMatchingResponse() {
        val queryBytes = byteArrayOf(
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        )
        val responseBytes = byteArrayOf(
            0x12, 0x34, 0x81.toByte(), 0x80.toByte(), 0x00, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        )
        val framedResponse = byteArrayOf(0, responseBytes.size.toByte()) + responseBytes
        val written = ByteArrayOutputStream()
        val completed = CountDownLatch(1)
        var received = byteArrayOf()
        var destination = ""
        val factory = VlessConnectionFactory { _, host, port ->
            destination = "$host:$port"
            object : VlessDuplexConnection {
                private val input = ByteArrayInputStream(framedResponse)
                override fun read(buffer: ByteArray): Int = input.read(buffer)
                override fun write(bytes: ByteArray) { written.write(bytes) }
                override fun close() {}
            }
        }
        val relay = VlessDnsTcpRelay(
            profileProvider = { profile },
            connectionFactory = factory,
            onResponse = { _, bytes -> received = bytes; completed.countDown() },
            onFailure = { throw AssertionError("DNS relay failed", it) }
        )
        try {
            relay.submit(
                UdpPacket(
                    sourceAddress = byteArrayOf(10, 77, 0, 2),
                    destinationAddress = byteArrayOf(1, 1, 1, 1),
                    sourcePort = 53000,
                    destinationPort = 53,
                    payload = queryBytes,
                    identification = 1,
                    ttl = 64
                )
            )
            assertTrue(completed.await(3, TimeUnit.SECONDS))
            assertEquals("1.1.1.1:53", destination)
            assertArrayEquals(byteArrayOf(0, queryBytes.size.toByte()) + queryBytes, written.toByteArray())
            assertArrayEquals(responseBytes, received)
        } finally {
            relay.close()
        }
    }

    @Test
    fun rejectsDnsQueryWithResponseFlagSet() {
        val latch = CountDownLatch(1)
        val relay = VlessDnsTcpRelay(
            profileProvider = { profile },
            connectionFactory = VlessConnectionFactory { _, _, _ ->
                throw IOException("Should not open upstream for a response packet")
            },
            onResponse = { _, _ -> },
            onFailure = { latch.countDown() }
        )
        try {
            relay.submit(
                UdpPacket(
                    byteArrayOf(10, 77, 0, 2), byteArrayOf(1, 1, 1, 1),
                    53000, 53, ByteArray(12).also { it[2] = 0x80.toByte() }, 1, 64
                )
            )
            assertTrue(latch.await(1, TimeUnit.SECONDS))
        } finally {
            relay.close()
        }
    }
}
