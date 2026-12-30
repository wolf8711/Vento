package com.vento.vpn.platform

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.CancellationSignal
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.net.InetAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** Real Android CancellationSignal; the intentionally parked DNS callback
 * is injected, so this fixture never sends a query to an outside resolver. */
@RunWith(AndroidJUnit4::class)
class AutoScanDnsRuntimeFixtureTest {
    @Test fun cancelSignalRejectsLateAnswerAndNumericAddressSkipsDns() {
        assertEquals("isolated-disposable", InstrumentationRegistry.getArguments().getString("fixture"))
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val cm = requireNotNull(context.getSystemService(ConnectivityManager::class.java))
        // The fixture uses the exact physical handle, not the default DNS path.
        val network = cm.allNetworks.firstOrNull {
            cm.getNetworkCapabilities(it)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true
        } ?: error("No physical fixture network")
        val entered = CountDownLatch(1)
        val signal = AtomicReference<CancellationSignal>()
        val callback = AtomicReference<(List<InetAddress>) -> Unit>()
        val batch = AutoScanDnsBatch { host ->
            Api29AutoDns(network, host) { chosen, name, cancellation, answer ->
                assertEquals(network, chosen)
                assertEquals("test.invalid", name)
                signal.set(cancellation)
                callback.set(answer)
                entered.countDown()
            }
        }
        val executor = Executors.newSingleThreadExecutor()
        try {
            val result = executor.submit<List<InetAddress>> { batch.resolve("test.invalid") { false } }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            assertFalse(signal.get().isCanceled)
            batch.close()
            assertTrue(signal.get().isCanceled)
            callback.get().invoke(listOf(InetAddress.getByAddress(byteArrayOf(127,0,0,1))))
            assertTrue(result.get(2, TimeUnit.SECONDS).isEmpty())
            androidAutoScanDns(network).use { numeric ->
                assertEquals("127.0.0.1", numeric.resolve("127.0.0.1") { false }.single().hostAddress)
                assertEquals(InetAddress.getByAddress(ByteArray(16).apply { this[15] = 1 }),
                    numeric.resolve("::1") { false }.single())
            }
            android.util.Log.i("AutoScanDnsFixture", "AUTO_DNS_CANCELLATION_SIGNAL_PASS")
        } finally { batch.close(); executor.shutdownNow() }
    }
}
