package com.vento.vpn.platform

import org.junit.Assert.*
import org.junit.Test

class PhysicalIcmpEchoTest {
    @Test fun exactReplyRejectsWrongTypeCodeSequenceNonceAndLength() {
        for (v6 in listOf(false, true)) {
            val request = PhysicalIcmpEcho.request(v6, ByteArray(16) { (it + 1).toByte() }, 0x1234)
            val reply = request.copyOf()
            reply[0] = (if (v6) 129 else 0).toByte()
            // Kernel-assigned identifier/checksum may differ; the connected
            // socket and exact unpredictable payload/sequence remain required.
            reply[2] = 12
            reply[4] = 34
            assertTrue(PhysicalIcmpEcho.exactReply(v6, request, reply, reply.size))
            for (offset in listOf(0, 1, 6, 7, 8, 23)) {
                val damaged = reply.copyOf()
                damaged[offset] = (damaged[offset].toInt() xor 1).toByte()
                assertFalse("offset=$offset family=$v6", PhysicalIcmpEcho.exactReply(v6, request, damaged, damaged.size))
            }
            assertFalse(PhysicalIcmpEcho.exactReply(v6, request, reply, reply.size - 1))
            assertFalse(PhysicalIcmpEcho.exactReply(v6, request, reply.copyOf(reply.size + 1), reply.size + 1))
        }
    }
}
