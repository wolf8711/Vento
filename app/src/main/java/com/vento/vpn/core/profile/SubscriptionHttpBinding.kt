package com.vento.vpn.core.profile

import java.io.Closeable
import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import javax.net.SocketFactory
import java.util.concurrent.atomic.AtomicBoolean

/** One selected Android network for the entire subscription transaction.
 * Core never chooses a second/default network on failure. */
internal class SubscriptionHttpBinding(
    socketFactory: SocketFactory,
    val resolve: (String) -> List<InetAddress>,
    private val isCurrent: () -> Boolean,
    private val watch: ((() -> Unit) -> Closeable)
) {
    private val invalidated = AtomicBoolean(false)
    private val selectedFactory = socketFactory
    val socketFactory: SocketFactory = object : SocketFactory() {
        override fun createSocket(): Socket {
            requireCurrent()
            return selectedFactory.createSocket()
        }
        // OkHttp must connect to the vetted addresses produced by the pinned
        // DNS callback, not ask a socket factory to perform another name lookup.
        override fun createSocket(host: String, port: Int): Socket = throw IOException("Unbound hostname socket is not allowed")
        override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket = throw IOException("Unbound hostname socket is not allowed")
        override fun createSocket(host: InetAddress, port: Int): Socket {
            requireCurrent()
            return selectedFactory.createSocket(host, port)
        }
        override fun createSocket(host: InetAddress, port: Int, localHost: InetAddress, localPort: Int): Socket {
            requireCurrent()
            return selectedFactory.createSocket(host, port, localHost, localPort)
        }
    }

    fun requireCurrent() {
        if (invalidated.get() || !runCatching(isCurrent).getOrDefault(false)) {
            invalidated.set(true)
            throw IOException("Сеть изменилась. Повторите обновление; прямой обход VPN запрещён.")
        }
    }

    fun observe(cancel: () -> Unit): Closeable = watch {
        invalidated.set(true)
        cancel()
    }
}
