package com.vento.vpn.platform

import android.content.Context
import com.vento.vpn.core.protocol.TunnelOptions

internal fun Context.tunnelOptions(): TunnelOptions {
    val values = getSharedPreferences("vento_connection_settings", Context.MODE_PRIVATE).all
    return TunnelOptions(
        mtu = (values["tun_mtu"] as? Int ?: 1500).coerceIn(1280, 9000),
        dnsStrategy = (values["dns_ip_strategy"] as? String)?.takeIf { it in TunnelOptions.strategies },
        blockUdp443 = values["quic_processing"] == "reject",
        multiplex = values["mux_enabled"] == true,
        fragmentTls = values["tls_record_fragment_enabled"] == true
    )
}
