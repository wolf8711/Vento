package com.vento.vpn.core.diagnostics

import org.junit.Assert.*
import org.junit.Test

class NativeDiagnosticBufferTest {
    @Test fun batchIsBoundedAndChronological() {
        val buffer = NativeDiagnosticBuffer(3)
        (1..5).forEach { buffer.add("event $it") }
        assertEquals(listOf("event 3", "event 4", "event 5"), buffer.drain())
        assertTrue(buffer.drain().isEmpty())
    }

    @Test fun clearingQueuedLogsDoesNotResurrectThemOnNextFlush() {
        val buffer = NativeDiagnosticBuffer()
        buffer.add("old")
        buffer.clear()
        buffer.add("new")
        assertEquals(listOf("new"), buffer.drain())
    }
}
