package com.vento.vpn.platform

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.vento.vpn.core.profile.VpnProfileStore
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.util.Base64
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Exact Android preference -> persisted profile -> production native probe.
 * The loopback peer only collects a real TLS ClientHello, then closes; it
 * never forwards traffic or returns a certificate. No positive payload or
 * full TUN claim is made by this negative handshake fixture.
 */
@RunWith(AndroidJUnit4::class)
class FragmentPreferenceFixtureTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext

    private fun clientHelloRecords(input: DataInputStream): Int {
        val hello = ByteArrayOutputStream()
        var records = 0
        while (records < 32) {
            assertEquals("Expected a TLS handshake record", 22, input.readUnsignedByte())
            assertEquals("TLS major version", 3, input.readUnsignedByte())
            input.readUnsignedByte()
            val length = input.readUnsignedShort()
            assertTrue("Invalid TLS record length", length in 1..18432)
            val payload = ByteArray(length)
            input.readFully(payload)
            hello.write(payload)
            records++
            val bytes = hello.toByteArray()
            if (bytes.size >= 4) {
                assertEquals("Expected ClientHello", 1, bytes[0].toInt() and 255)
                val size = ((bytes[1].toInt() and 255) shl 16) or
                    ((bytes[2].toInt() and 255) shl 8) or (bytes[3].toInt() and 255)
                assertTrue("Invalid handshake length", size in 34..65536)
                if (bytes.size >= size + 4) return records
            }
        }
        error("ClientHello incomplete after bounded record count")
    }

    private fun link(protocol: String, port: Int): String {
        val uuid = "123e4567-e89b-12d3-a456-426614174000"
        return when (protocol) {
            "VLESS" -> "vless://$uuid@127.0.0.1:$port?security=tls&sni=localhost#TLS-fixture"
            "VMess" -> {
                val json = JSONObject().put("v", "2").put("ps", "TLS fixture").put("add", "127.0.0.1")
                    .put("port", port).put("id", uuid).put("aid", "0").put("scy", "auto")
                    .put("net", "tcp").put("tls", "tls").put("sni", "localhost").toString().toByteArray()
                val encoded = Base64.getEncoder().withoutPadding().encodeToString(json)
                // Independently verify the generated fixture and retain the decoder in the
                // separately desugared instrumentation APK, which shares the app classloader.
                assertArrayEquals(json, Base64.getDecoder().decode(encoded))
                "vmess://" + encoded
            }
            "Trojan" -> "trojan://synthetic-token@127.0.0.1:$port?security=tls&sni=localhost#TLS-fixture"
            "HTTPS" -> "https-proxy://synthetic:token@127.0.0.1:$port?sni=localhost#TLS-fixture"
            else -> error("Unknown fixture protocol")
        }
    }

    @Test fun preferenceChangesActualNativeTlsRecordsAndUnverifiedPeerCannotPass() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("fragmentFixture") == "true")
        val settings = app.getSharedPreferences("vento_connection_settings", Context.MODE_PRIVATE)
        val old = settings.all["tls_record_fragment_enabled"]
        val status = app.getSharedPreferences(VentoVpnService.STATUS_PREFS, Context.MODE_PRIVATE)
        val store = VpnProfileStore(app)
        val executor = Executors.newSingleThreadExecutor()
        VentoProbeSession.stop()
        status.edit().clear().putString(VentoVpnService.KEY_STATE, VentoVpnService.STATUS_DISCONNECTED)
            .putBoolean(VentoVpnService.KEY_DESIRED, false).commit()
        try {
            for (protocol in listOf("VLESS", "VMess", "Trojan", "HTTPS")) {
                for (enabled in listOf(false, true)) {
                    assertTrue(settings.edit().putBoolean("tls_record_fragment_enabled", enabled).commit())
                    assertEquals(enabled, app.tunnelOptions().fragmentTls)
                    ServerSocket(0, 4, InetAddress.getByName("127.0.0.1")).use { listener ->
                        listener.soTimeout = 12_000
                        val read = executor.submit(Callable {
                            listener.accept().use { socket ->
                                socket.soTimeout = 6_000
                                clientHelloRecords(DataInputStream(socket.getInputStream()))
                            }
                        })
                        val saved = store.save(link(protocol, listener.localPort))
                        val profile = checkNotNull(store.selected())
                        assertEquals(saved.identity, profile.identity)
                        val id = VentoProbeSession.start(app, profile)
                        try {
                            // Documentation-only target inside the local proxy protocol;
                            // the fixture closes at ClientHello and never connects to it.
                            val result = VentoProbeSession.test(id, url = "http://192.0.2.1/generate_204", timeoutMillis = 6_000)
                            val count = read.get(8, TimeUnit.SECONDS)
                            assertFalse("An unverified peer cannot be accepted as healthy",
                                result.delayMillis > 0 && result.error.isBlank())
                            if (enabled) assertTrue("$protocol: expected split ClientHello", count >= 2)
                            else assertEquals("$protocol: unexpected TLS split while off", 1, count)
                            android.util.Log.i("VentoFixture", "FRAGMENT_PREF protocol=$protocol enabled=$enabled records=$count negative_proof=true")
                        } finally {
                            VentoProbeSession.stop(id)
                        }
                    }
                }
            }
        } finally {
            VentoProbeSession.stop()
            executor.shutdownNow()
            settings.edit().apply {
                if (old is Boolean) putBoolean("tls_record_fragment_enabled", old)
                else remove("tls_record_fragment_enabled")
            }.commit()
            status.edit().clear().commit()
        }
    }
}
