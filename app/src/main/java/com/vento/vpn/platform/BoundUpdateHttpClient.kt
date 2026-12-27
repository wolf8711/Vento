package com.vento.vpn.platform

import com.vento.vpn.core.profile.SubscriptionHttpBinding
import com.vento.vpn.core.profile.PublicOnlySubscriptionDns
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.net.Proxy
import java.util.concurrent.TimeUnit

/** GitHub checks and APK redirects use one captured Android Network.
 * No global DNS, proxy selector, HTTPS downgrade or physical retry after route loss.
 * Local-file installation does not use this path. */
internal fun <T> withPinnedUpdateResponse(binding: SubscriptionHttpBinding, url: String,
                                          headers: Map<String, String> = emptyMap(),
                                          block: (Response) -> T): T {
    require(url.startsWith("https://"))
    binding.requireCurrent()
    val client = OkHttpClient.Builder()
        .dns(PublicOnlySubscriptionDns { host ->
            binding.requireCurrent()
            binding.resolve(host).also { binding.requireCurrent() }
        })
        .socketFactory(binding.socketFactory)
        .proxy(Proxy.NO_PROXY)
        .followRedirects(true)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .connectTimeout(30, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .build()
    val request = Request.Builder().url(url).header("User-Agent", "Vento-Android-Updater")
    headers.forEach { (name, value) -> request.header(name, value) }
    val call = client.newCall(request.build())
    binding.observe(call::cancel).use {
        binding.requireCurrent()
        call.execute().use { response ->
            binding.requireCurrent()
            val result = block(response)
            binding.requireCurrent()
            return result
        }
    }
}

