package com.vento.vpn.core.profile

import java.io.Closeable
import java.io.IOException
import java.net.InetAddress
import javax.net.SocketFactory
import java.util.concurrent.atomic.AtomicBoolean

/** One selected Android network for the entire subscription transaction.
 * Core never chooses a second/default network on failure. */
internal class SubscriptionHttpBinding(
    val socketFactory: SocketFactory,
    val resolve: (String) -> List<InetAddress>,
    private val isCurrent: () -> Boolean,
    private val watch: ((() -> Unit) -> Closeable)
) {
    private val invalidated = AtomicBoolean(false)

    fun requireCurrent() {
        if (invalidated.get() || !runCatching(isCurrent).getOrDefault(false)) {
            invalidated.set(true)
            throw IOException("Сеть подписки изменилась. Повторите обновление; прямой обход VPN запрещён.")
        }
    }

    fun observe(cancel: () -> Unit): Closeable = watch {
        invalidated.set(true)
        cancel()
    }
}
